# ポリシー作成ガイド

[English](policy-authoring.md) / [コマンド・設定リファレンス](guide.ja.md#5-ポリシーリファレンス)

このガイドでは、デプロイで実際に収束させる手順で MCP サーバー用の KDL ポリシーを作成します。
狭い default-deny の土台で起動し、サーバーを動かし、監査ログの拒否を読み、
拒否が裏付けた条項だけを足し、差分を pin し直す流れです。
`generate-policy` は土台となる草案を得る方法の 1 つです — 出力にはツール定義や実行に必要な権限が欠けていることがあり、出力を保存できたことと利用可能なポリシーが完成したことは別です。

既に草案がある場合は[権限の編集](#editing)から進めてください。[用途別の例](#recipes)、[動作確認](#verification)、[問題の切り分け](#troubleshooting)も参照できます。

## Auditor はツールの引数をどう読むか

条項を書き始める前に、`tools/call` の `params.arguments` を Auditor がどう分類するかを押さえておくと判断しやすくなります — 分類されるのは既知キーだけではなく全ての文字列値で、制限付きツール上の未認識フィールドは、その値がリソースを指し得る形の場合にだけ拒否されます。何も指さない裸の単語はデータとして転送されます。

<a id="argument-classification"></a>

### 何が分類され、何が拒否されるか

- **パスターゲット**: 値がパスらしい場合（`/abs`、`../rel`、`file:///x`）、またはパスフィールド名のキーの下にある全ての値 — 既知名の `path`、`paths`、`file`、`filename`、`filepath`、`directory`、`dir`、`dest`、`destination`、`source`、`output`、`target`、`root`、`cwd` に加え、任意の `*_path` / `*_paths`（スネークケース）・`*Path` / `*Paths`（キャメルケース）キー。`*Path` の語幹が `xpath`（`XPath`、`xPath`、`nodeXPath` など）のキーは XPath 式を運ぶため名前で除外されます。その他のサフィックス系キー — `jsonPath`・`JSONPath`・`json_path` といった `json` 語幹の綴りを含む — は値で判定され、`/` も `\` も含まない JSONPath 式（`$`、`$.items[0]`、`$[0]`）はクエリ引数として免除され、それ以外の値は引き続き検査対象です。
- **ネットワークターゲット**: `scheme://` URL、IP リテラル、`host:port`、`[v6]:port`、およびネットワークフィールド名（`url`、`host`、`uri`、`endpoint`、`origin`、別名 `addr`、`peer`、`server`、`socket`、`proxy` など）の下の裸のホスト名。値が URL 形の場合は、キー名がパス系でもネットワークターゲットとして扱われます。
- **予約済み秘密パス**: 任意のキーの下で予約済み秘密パス（`.env`、`.ssh`、`.gnupg`、`.aws/credentials`）を綴る値は、どの allow glob でも開けない秘密パスとして分類されたままです。
- **既知のペイロードフィールド**: `content`、`text`、`data`、`note`、`prompt`、`value` などはセレクタではなくデータを運びます。
- **その他は未分類**: 制限付き契約を持つツール — fs の `allow`/`deny`/`require` 規則、ツール `network` ブロック（`allow none` を含む）、`side_effect="read_only"`、グローバル outbound 規則 — では、それでもリソースを指し得る形の未分類の値（区切り、`~`/`$`/`%`/`@` のシジル、ドットを含む）は拒否されます。識別・資格情報系のキー（`id`、`user`、`username`、`token`、`secret`、`password`、`auth`）はペイロードではなく、その値は未認識フィールドと同様に分類を経ます。

この最後の拒否が、記憶系や課題管理系のサーバーで `"Acme Corp."` や `"contact alice@example.com"` のような正当な自由記述の文字列を拒否する原因です。

<a id="declaring-opaque-argument-fields"></a>

### 自由記述の欄の宣言（`arguments { opaque }`）

欄が文章を運ぶと分かっている場合 — 表示名、メモ、自由形式のリスト — は opaque として宣言し、その欄の値に未認識フィールド拒否がかからないようにできます。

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

- 裸の名前は `params.arguments` の最上位キーを指します — 値がオブジェクトや配列の場合、その配下のサブツリー全体が opaque になるため、`opaque "entities"` は `entities[*].name` をはじめ要素内の全メンバーをカバーします。JSON Pointer 形式 `/params/arguments/entities/name` は、オブジェクトや配列要素の中の特定のメンバーだけを指します（`~0`/`~1` エスケープはデコードされ、`*` ワイルドカードは受理されません）。1 ツールあたり最大 64 欄です。
- `arguments` は `policy version=2` が必要で、`extends`、`include`、条件の合った `when` を通して和集合でマージされます — 宣言は適用範囲を増やすだけです。
- 宣言が免除するのは**未認識フィールド拒否だけ**です。宣言した欄でも、秘密パスの綴りや資源形の値（`scheme://` URL、IP リテラル、`host:port`、パスらしい値）は従来どおり分類・検査され、`read_only` はホストや URL を拒否し続けます。パス・ホスト・URL を決して運ばない欄にだけ opaque を宣言してください。宣言した欄は `check` と `plan` でツールごとに一覧表示され、監査の `tool_call.allowed` レコードには呼び出しが宣言済み欄をいくつ使ったかが記録されます — 値そのものは記録されません。

### `arguments { opaque }` と `deputy extract` の違い

2 つの仕組みは異なる問いに答えます。`deputy role="use"` の `extract` は資源引数を**束縛**します — ポインタが要求から抽出したパスは全て `known_paths` 済みでなければならず、欄が運べる資源の値を絞ります。`arguments { opaque }` は逆の主張です — その欄は資源を決して運ばないので、束縛するものはありません。ポリシーが検査すべきパスを運ぶ欄には `deputy` を、自由記述のテキストを運ぶ欄には `opaque` を使います。

## 1. 対象と許可する操作を決める

最初は、1 サーバーにつき 1 ポリシーファイルにすると設定を追いやすくなります。次の情報を確認します。

| 確認するもの | 例・決める内容 |
|---|---|
| 起動コマンド | 実行ファイル、スクリプト、引数、作業ディレクトリ。通常利用時と同じものを使う |
| 実際のツール名と引数 | サーバーの説明や MCP クライアントの `tools/list` で確認する。`read_file` などの名前を推測して追加しない |
| 起動に必要なファイル | 実行ファイル、Python/Node などのランタイム、ライブラリ、証明書、設定ファイル |
| ツールに読ませる場所 | 例: `/srv/mcp-data/public/`。起動用ファイルとは分けて考える |
| 書き込み先 | 必要な場合だけ、専用の出力ディレクトリを用意する |
| 通信先 | 外部通信が必要か。必要ならツールが受け取る URL・ホスト名と実際の接続先を確認する |

ファイルアクセス権限のパスには絶対パスを推奨します。Windows では検証可能なローカルドライブを使います。`C:/mcp/data/**` のように `/` を使うと KDL のバックスラッシュのエスケープを避けられます。
Windows の `/workspace` は作業ディレクトリがあるドライブのルートを基準に解決され、ダイジェストによる承認が必要です。
コンテナ内の権限はコンテナ内のパスで記述します。`--policy` に渡すファイルの場所は、guard を起動する側のパスです。
出力先など、OS の許可対象にするディレクトリはレビュー前に作成してください。未作成の対象の代わりに親ディレクトリへの権限が追加されることはありません。

**ポリシーソースのプロビナンス。** ポリシーは単なるプロジェクト
ファイルではなく起動権限として扱ってください。Unix のネイティブワーク
ロードはランチャーと同じ uid で実行され、Windows の AppContainer
ワークロードのトークンにも起動ユーザーの SID が残るため、そのユーザー
所有のポリシーは、許可済み書込みツリーへ以前のワークロードが置いた
ものと区別できません。本番のネイティブ起動では、ルート文書と全ての
`extends`/`include`/`@file` ソースを、置換チェーンを含めてオペレーター
制御下のストア（Unix では root 制御、Windows では管理者制御）へ置くか、
保存した `mcp-writ policy resolve --format json` スナップショットで
合成済みポリシーをレビューし、その同じスナップショットから取り出した
`.policy.hash` を `MCP_WRIT_POLICY_APPROVAL_SHA256` に固定してください
（起動先のホストで、起動時と同じ `--server` 選択と `MCP_WRIT_ENV` を使用 — ポリシーに相対ファイルシステムルールがある場合に限り、起動時と同じ作業ディレクトリから）。

ファイルシステムルールに相対パスや差し替え可能なリンクがある場合は、オペレーター制御下のストアや `MCP_WRIT_ALLOW_REPLACEABLE_PATHS=1` を使っていてもこのダイジェストが必須です。`.policy.trusted_root` がレビュー時の作業ディレクトリであることを確認してください。`workspace-data/**` などの相対パスでは、このルート内を指すリンクを利用できます。ルート外の対象は絶対パスで別途明示します。`.policy.filesystem[]` の各項目で `declared`、`resolved`、`identity`、`exists` を照合してください。パス解決に失敗すると `.policy.hash` が `null` になります。`.policy.approval_error` を確認し、ルールを修正して再度解決してください。

ファイルシステムの許可・拒否ルールがあるポリシーでは、再レビューしてネイティブ起動用の旧ダイジェストを更新してください。絶対パスの場合も、OS と各パスの固定部分の解決先・識別情報がダイジェストに含まれます。作業ディレクトリ自身の識別情報が含まれるのは、相対ファイルシステムルールが少なくとも 1 つ存在するときだけです — 相対スペルは起動時に cwd オブジェクトへ解決されるためで、絶対パスのみのポリシーは cwd の状態を認証せず、どのディレクトリから起動してもダイジェストは変わりません。未作成の場合は最も近い既存の祖先と未作成部分が対象になります。承認対象が変わったら — 相対ルールを持つポリシーでは作業ディレクトリが変わったときも — 再承認してください。

root 制御下の Unix ストアは、ネイティブワークロードが root で実行される
場合には単体では不十分です — uid 0 のワークロードは同じ root 身分を共有
するため、所有権ではオペレーターのバイト列と置かれたバイト列を区別
できません。ダイジェストで承認するか、ワークロードを非 root ユーザーで
実行してください。Linux と macOS のストア判定はファイルシステムも区別します —
FUSE 系ファイルシステム上のポリシー葉や置換チェーン構成要素は拒否され
ます。ユーザースペースサーバーが、信頼対象の所有権・inode 同一性・バ
イト列を作れるためです。この否定判定は、あらゆるリモートファイルシス
テムが信頼できることの証明ではありません — ストレージのプロビナンスが
不確かなら effective digest で承認してください。
`wrap-image`、`containerize`、`run-image`、VM 向け export、`dns-gate` では、
オペレーター制御下のストアを使うか、ホスト側で `.policy.document_hash` を
固定します。承認変数はゲストへ転送されません。ゲストの相対パスは、
作業ディレクトリが固定の `app_dir` で、その配下を直接指す場合に限り
利用できます。承認設定はワークロードが
書き込めるどのツリーにも置かず、レビュー済みの変更ごとにダイジェストを
再計算します。
`MCP_WRIT_ALLOW_REPLACEABLE_PATHS=1` は従来の user-owned source 判定を
残す監査済みダウングレードにすぎません。プロジェクト内ポリシーは草案
としては便利ですが、サンドボックス内ワークロードがそのツリーへ書ける
場合、それだけでは本番のプロビナンスになりません。

## 2. 狭い default-deny のポリシーから始める

土台となるファイルが許可するのは、サーバーの起動に必要な読み取りパスと
利用するツールだけに留め、それ以外は default-deny にします。土台の作り方は
3 つあります。どれを選んでも作業は `policy.kdl` に対して進めますが、
写し方は土台で異なります — 「[草案を生成する](#草案を生成する)」経路だけは
生成済みの `policy.draft.kdl` をコピーし、「レビュー済みの例を継承する」
「最小の骨格を書く」では各節に示した KDL を `policy.kdl` として保存します
（以後の再生成は別ファイルへ行い、編集済みの `policy.kdl` を上書きしない
ようにします）。

```sh
cp policy.draft.kdl policy.kdl    # 草案を土台にする場合のみ
```

PowerShell では `Copy-Item -LiteralPath policy.draft.kdl -Destination policy.kdl` を使えます（草案経路のみ）。

### レビュー済みの例を継承する

`examples/policies/` には、版を固定した実 MCP サーバ 4 本のレビュー済みポリシーがあります — `filesystem.kdl`、`memory.kdl`（Node）、`time.kdl`、`git.kdl`（Python）— それぞれ実測したツール一覧を `tools-list-hash` で固定しています。意図的にホスト固有のパスを含みません。デプロイ側のポリシーはこれを `extends` し、ホストの `defaults`（インタプリタの読み取りパス、データルート）と `server` スコープのツール規則を足します。

```kdl
policy version=1
extends "examples/policies/filesystem.kdl"
defaults {
    filesystem {
        allow "/usr/lib/node" mode="read"          // 解決済みの node プレフィックス
        allow "/srv/mcp/node_modules" mode="read"  // サーバのパッケージツリー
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

`extends` のパスは書かれたファイルからの相対パスで解決され、多段も機能します。各例は `runtime/node.kdl` または `runtime/python.kdl` を継承しています。このポリシーを `/opt/mcp-config/policy.kdl` に保存する場合は、`examples/policies/filesystem.kdl` とそれが継承する `examples/policies/runtime/` を `/opt/mcp-config/` 配下に配置してください。これらの runtime ファイルに入っているのは、実測したインタプリタの syscall 許可リスト（`defaults.syscalls` — Linux seccomp 用で、macOS／Windows には適用されません。両 OS では sandbox-exec プロファイルと AppContainer 付与が代わりに強制します）と、ホスト側で追加すべき読み取りパスの一覧（コメント）です。runtime ポリシーはそのまま共有し、サーバポリシーがツール一覧を固定し、ホストポリシーがパスを与える分担です。

これらのサーバーと `fetch` には、`policy version=4` 用の例も `examples/policies/v4/` にあります。こちらでは、書き込むツールと読み取るだけのツールが別々のプロセスで動くため、あるツールにだけ許した権限を、ほかのツールは使えません。v4 のポリシーは旧版を継承できないので、別のファイルにしています。書くべきホスト側のポリシーは、各ファイルの冒頭に示しています。

```kdl
policy version=4
extends "examples/policies/v4/filesystem.kdl"
runtime {
    filesystem {
        allow "/usr/lib/node" mode="exec"          // 解決済みの node プレフィックス
        allow "/srv/mcp/node_modules" mode="exec"  // サーバのパッケージツリー
    }
}
server "filesystem" {
    server-defaults { filesystem { allow "/srv/data/**" } }
    tool "read_text_file"
    tool "write_file" { filesystem { allow "/srv/data/**" mode="write" } }
}
```

マージはフィールド単位です — `extends` は親の実効ポリシーに子の文書を重ね、`include` は取り込むファイルのサブツリー全体（その祖先やマッチした `when` 由来の値を含む）を重ね、マッチした `when` ブロックが最後に適用されます。マージの結果として、確立済みの fail-secure 設定が弱まる場合 — `confused_deputy_protection`、`trajectory`、既定以外に選んだ `logging level` や `fail_closed`、`sandbox allow_degraded`、`sandbox require_lifetime_boundary` の解除、`secret-overlay`、`deny host="*"` の外向き posture、`inbound` リスナ許可、`environment` 制限 — には、ローダーが弱化を宣言したファイル名入りの `Warning:` 行を出します。include したサブツリーが黙って姿勢を下げることはありません。

`scripts/check-server.sh` / `scripts/check-server.ps1` は Cargo なしで結果を健全性確認します — dry-run のハンドシェイクと `tools/list`、サンドボックス下での同じやり取り、任意で `tools/call` 1 回を実行し、いずれかが失敗すれば非ゼロで終了します。[開発ガイド](development.md#real-mcp-server-verification)を参照してください。

### 最小の骨格を書く

対象サーバーに合うレビュー済みの例がない場合は、手順 1 で確認した
ツールを宣言した骨格から始めます — 起動時の読み取り許可はまだ含みません。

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

この骨格はあくまで編集の起点であり、そのままでは通常起動に足りません —
`defaults.filesystem` には `secret-overlay` だけで読み取り許可がなく、
`defaults.syscalls` もありません。`run` で動かす前に、インタプリタと
共有ライブラリへの読み取り許可を `defaults.filesystem` に、syscall 一覧を
`defaults.syscalls` に足してください（インタプリタ系なら、リポジトリ直下の
`policy.kdl` から `examples/policies/runtime/node.kdl` や
`examples/policies/runtime/python.kdl` を `extends` するのが最も簡単で、
syscall 一覧と必要な読み取りパスのコメントを継承できます）。

### 草案を生成する

`generate-policy` も土台の 1 つであり、完成したポリシーではありません。
まずはサーバーを実行しない静的解析で出力します。以下のコマンド・パスを実際のものに置き換えてください。

```sh
mcp-writ generate-policy --output policy.draft.kdl -- python /opt/mcp-server/server.py
```

ネイティブ ELF / Mach-O なら `-- /opt/mcp-server/my-mcp-server`、JavaScript なら `-- node /opt/mcp-server/server.js` のように指定します。
ネイティブ解析は ELF（x86-64 / AArch64 Linux）と Mach-O（arm64 Darwin）向けであり、Windows の `.exe`（PE）をそのまま解析するものではありません。
ソース解析も対応する登録形式・ハンドラに限られます。動的登録や `python -m` などでソースを特定できない場合は、実際のツール一覧をもとに手動で補います。
`--project <dir>` は依存関係などのヒントを加えるオプションで、ツール検出や権限の完成を保証しません。

サーバーを実行してツール定義とスキーマを取得する場合は、別のファイルへ出力します。

```sh
mcp-writ generate-policy --live-discovery --output policy.discovered.kdl -- python /opt/mcp-server/server.py
```

`--live-discovery` は既定で Warden サンドボックス内で `tools/list` を実行します — 制限された環境、deny-all の外向き通信、private TMPDIR、解決済みコマンドツリーとインタプリタランタイムへの読み取り許可、secret overlay、子孫プロセスの追跡を持つ発見用ポリシーで動き、サンドボックスを構築できない場合はプレーン実行へ戻らず fail-closed で失敗します。読み取り許可には各パス引数の親ディレクトリも含まれます。ただし、ファイルシステムサーバーに渡すディレクトリのように、サーバーが扱うディレクトリを絶対パスで指定した場合は、そのディレクトリだけが対象です（プログラム自体を指すディレクトリと、`uv` などのランチャーに渡すディレクトリは、親も対象になります）。`/srv` のような `/` 直下のディレクトリは、引数に指定しても対象になりません — 予約名の carve は既知の秘密名だけを外すため、エントリポイントと同じディレクトリの兄弟ファイルはサンドボックス内から読め、deny-all egress が閉じるのはネットワークだけです。サーバー自身が返す `tools/list` はツール説明文に読み取った内容を載せられるため、未レビューのサーバーに `--live-discovery` を向けるときは、使い捨ての起動ディレクトリや VM／コンテナなど、隔離されたデータに限定してください。明示的なダウングレードは2通りあります — `--unsafe-unsandboxed-discovery` は周囲の親環境のまま直接実行し、親環境の内容すべてがサーバーへ届くため、未レビューのサーバーは使い捨ての VM かコンテナの中に限定してください。`MCP_WRIT_SKIP_SANDBOX` は OS サンドボックスと子孫プロセスの寿命管理を外しますが、制限環境と専用 TMPDIR は維持します。
認証情報などの環境変数が渡らず検出に失敗する場合は、手動で設定を作る方法もあります。`run` は既定で子の環境を制限します — 親の環境変数が届くのは `defaults.environment` に `inherit-parent #true` を宣言するか `allow` に列挙した場合だけです。

草案は既定で `policy version=2` を宣言します。`--policy-version 3` を渡すと `version=3` の草案になり、後述の「`policy version=3` — 既定は追加、置換は明示」の加算既定の合成規則でそのまま読めます — v3 では必須で v2 では使えない `replace=#true` を、ツールを閉じる `allow none=#true` に併記します。v3 の草案に対する `check` は `migration: null`（シミュレーション対象外）を返します。パスを取らないツールを含む v2 の草案では、移行プレビューが `simulation_failed` になります。v3 の規則では、単独の `allow none=#true` が `defaults` の許可を消さなくなるためです。これは情報表示だけで、status も終了コードも変わりません。version 3 へ移るときは `--policy-version 3` で草案を生成し直してください。

`--policy-version 4` を渡すと、権限の違うツールを別々のプロセスで動かす草案になります（後述の「`policy version=4`」）。v2・v3 の草案とは、次の点が違います。

- サーバーの起動に必要なパスは `defaults` ではなく `runtime` に入ります。インタプリタ、ライブラリ、`node_modules` などのパッケージは `mode="exec"`、サーバー本体のフォルダーは `mode="read"` です。
- `server` に `workers "split"` が付きます。メモリー上のデータを共有するツールがあれば、同じ `worker="名前"` を付けてください。読み込み時に `control` を求められたら、`workers "split" control="read_file"` のようにツール名を書きます。そのツールのプロセスが、ツール呼び出し以外に応答します。権限が最も少ないものを選んでください。
- 草案がツールに与える権限は、プログラムを起動すると分かったツールの `process { allow }` だけです。ファイルと宛先は推測せず、必要なツールの上に、書き方の例を `// REVIEW:` で示します。呼び出し元がパスを渡すツールには `argument="名前"`、呼び出し元が指定しないファイルを使うツールには `argument=#false` を付けた例になります。
- `npx` のようにサーバーを別のプロセスとして起動するコマンドでは、`runtime { process { allow } }` が入ります。これは全ツールに効くので、できれば `node server.js` のようにサーバーを直接起動し、この行を消してください。

生成した草案を土台にする前に、次を確認します。

- `server` / `tool` がない場合は、利用する実際のツールを追加する。ポリシーにないツールは拒否される。
- `defaults.filesystem` に許可パスがない場合は、起動用ファイルを補う。v4 の草案では `runtime { filesystem }` に補う（v4 は `defaults.filesystem` を拒否する）。
- `// REVIEW: tool-paths:` の付いたツールには、使ってよいデータをツール内に足す（`filesystem { allow "/data/**" mode="read" }`）。v4 の草案ではこれだけでよいが、呼び出し元が指定しないファイルには、草案の例のとおり `allow` に `argument=#false` を付ける。付けないと、パスを渡さない呼び出しが拒否される。v2・v3 の草案は `server-defaults { filesystem { allow none=#true } }` で全ツールを閉じているため、`defaults.filesystem` に足すだけではツールに届かない。macOS と Windows では両方に足す。自分で許可または追加したツールがパスを取らない場合は `filesystem { require-path #false }` が要る（スキーマから分かるものには草案が付ける）。
- `REVIEW` / `WARNING` の理由を確認する。未束縛のハンドラや証拠不足のツールには、`side_effect` が付かないことがある。
- ライブ検出で得た `args_schema` と `tools-list-hash` は内容を確認して引き継ぐ。手動で架空のハッシュを記入しない。
- `// REVIEW: schema-unsupported: inputSchema uses unsupported schema features` というコメントは、検出したスキーマが**コピーされなかった**ことを示す — そのツールの引数検証に頼る前に、レビュー済みの `args_schema` を自分で書く。
- 冒頭の `// NOTE: N/N tools in this draft carry no capability grounding` は、検出ツールがすべて `deny=#true` で出力されたことを示す。生成バグではない。ハンドラが解析で追えないコードに到達しているか、ツール名が文字列リテラルとしてハンドラに結び付いていない（ディスパッチャ）ためで、各ツールの理由は `// REVIEW:` マーカーに出る。許可判断は運用者がツール単位で行う — `deny=#true` を外すのはレビューして残すエントリのみ。整合性の拠り所は `tools-list-hash` pin — pin が出ていない草案では NOTE がその旨を述べ `--live-discovery` か別のレビュー済み手段を求める — で、サーバー更新時は再生成して差分レビューする（guide §4.3・§8.2 参照）。`K/N` の件数は**一部**のツールだけ根拠を欠くことを示す。
- 解釈系サーバー(`-- node server.js`、`-- python server.py`、`python -m <module>` など、モデル化済みインタプリタを名指す argv)では、草案の `syscalls` ブロックにインタプリタ共通の Linux ベースライン — `examples/policies/runtime/node.kdl` / `python.kdl` と同じ許可リスト — が埋め込まれる(`extends` は不要)。直下の `// REVIEW` 注記は変わらず有効: ワークロード固有の syscall が欠けることがあり、stderr や監査ログの `unknown syscall` / EPERM が追加すべき名前を示す。
- 同じ起動では、`defaults.filesystem` にも解決済み argv 由来の読み取り許可が投入される — 解決済みインタプリタのディレクトリとインストール prefix、`argv[0]` 表記位置の prefix（venv の `bin/python` は `site-packages` を抱えるツリーを指し、`pyvenv.cfg` の `home=` はコピー型 `python.exe` からは見えないベース prefix を指す）、ペイロードの import が解決されるパッケージツリー、共有 runtime ファイルが挙げるホストパス。各行に `// seeded from …` の由来コメントと `// REVIEW: runtime-seed:` マーカーが付く — サーバーが読む許可だけ残して削る。ファイルシステムのルート、ホームディレクトリ、無関係なプログラムが共用するディレクトリ（`/tmp`、`/etc`、`/opt`、`~/.local`、`~/Downloads` など）は許可せず、その直下に置いたスクリプトはファイル単体で許可する。隣にモジュールを持つサーバーは専用のディレクトリに置く。データ・作業ディレクトリは推測しないため手で足す。
- コメントアウトされた `// environment { allow "…" }` 行が、ランタイム別の固定の環境変数候補を列挙する。草案は何も有効化しない — サーバーが実際に読む名前をアンコメントするまで、子の制限環境は変わらない。
- 草案は `server "auto-generated"` 内に起動対象もピンする。`binary-hash` は解決済み `argv[0]`（ネイティブバイナリ、または `python server.py` / `node index.js` のインタプリタ）、`entrypoint-hash` はスクリプトペイロードの第 1 引数を対象にする。これらのダイジェストは**このホスト**のファイルを対象にするため、横の REVIEW コメントが示すとおり、デプロイ先ホストでハッシュを再計算する（そこで `generate-policy` を再度実行するか、同じ対象をハッシュする）。サーバーまたはインタプリタを更新したら草案を再生成する。起動対象を束縛できない形 — `python -m <module>`、`npx <pkg>`、inline eval（`-c` / `-e` / `--eval` / `--command`、node では `-p` / `--print`、perl では `-E`。連結・`=` 形式を含む）— ではペイロードのハッシュは出さず、理由を `// REVIEW:` コメントで記録する。推測したハッシュを補ってはならない。起動対象のハッシュエントリを指定したポリシーでは、`binary-hash` ターゲットが起動実行ファイルと正規化同一でない、`entrypoint-hash` ターゲットが実行ファイルでも第 1 ペイロード引数でもない、ダイジェスト不一致、エントリが `lockfile-hash` / `docker-manifest-hash` のみ、または argv が inline eval の場合に `run` は fail-closed で起動を拒否する。ハッシュエントリを持たないポリシーでは、起動対象の束縛検査は行われない。両ピンとも起動直前にパス一致と内容で再検証され、実行ファイルは pin 済みオブジェクト自体を exec する（Linux では `/proc/self/fd` ディスクリプタ、その他の Unix では所有者限定ディレクトリの staged コピー、Windows ではセッション中 share-mode ピンを保持した実パス）。ペイロードに束縛された entrypoint スクリプトは実パスで起動する — インタプリタが兄弟・相対 import をそのパスから解決するため — このとき Unix では、許可されたどのワークロードもスクリプトを置換できないという証明が条件になる — ユーザー所有だけでは不十分で、許可されたワークロードは通常ランチャーと同じ uid で動くためである。葉と表記・正規化両方の置換チェーンの全構成要素が root 制御下で、ワークロードが uid 0 でないことを要求し、証明できなければ fail-closed で起動を拒否する。pin するスクリプトは、Linux namespaced 経路を含む全 Unix 経路で root 制御のストアに置く（`MCP_WRIT_ALLOW_REPLACEABLE_PATHS=1` が監査される明示的な opt-out）。Linux namespaced 経路は検証済みコピーを多層防御として mount するが、ホスト側の rename は bind mount が従う dentry ごと動かせるため、root 制御の証明を緩めない。

草案を採用した後、このレビューを正直に保つゲートが2つあります。ロード時には、`MCP_WRIT_REVIEW_MODE=refuse`（別名 `strict`）が、`// REVIEW` マーカー — ルートファイルと `extends`/`include` の祖先ファイルの全て — を残したポリシーのロードをポリシー検証エラーで失敗させます。既定の `warn` は各マーカーのファイルと行を表示して続行し、`off` は意図的に保持する草案向けに警告を黙らせます。デプロイ後は、[`mcp-writ check --policy policy.kdl [-- <command>]`](guide.ja.md#415-check--ポリシードリフト再検証) が宣言済みの全 pin（`binary`/`entrypoint`/`lockfile`/`docker-manifest`/`tools-list` の各ハッシュ）を現行アーティファクトと再照合し — `-- <command>` が起動 argv を指す場合は `binary-hash`/`entrypoint-hash` の target が依然としてその起動を束縛するかも再検査し — 残ったマーカーを帯域内の drift として報告します。CI 向け終了コードは 0 clean / 1 drifted / 2 invalid です。

**ランチャー型コマンドは、ペイロードを pin する前に起動形の変更が必要です。** `npx <pkg>`、`npm exec`、`uvx` / `uv run`、`python -m <module>`、`docker run …` などはペイロードを実行時に解決します — argv が指すのはパッケージやモジュールのトークンであり、束縛可能なファイルではありません。したがって `binary-hash` が載せられるのは解決済み `argv[0]` のランチャーイメージだけであり、解決済みパッケージファイルを指す `entrypoint-hash` は起動を失敗させます（entrypoint のターゲットは実行ファイルかその第 1 ペイロード引数でなければならない）。ペイロードを pin するには、解決済みエントリポイントを直接起動します — `npx <pkg>` の代わりに `node /abs/path/node_modules/<pkg>/<entry>.js` — そして**両方**の pin を宣言します: 解決済みインタプリタへの `binary-hash` と、スクリプトへの `entrypoint-hash` です。この組み合わせは強制されます: ペイロードに束縛される `entrypoint-hash` は、インタプリタへの `binary-hash` とモデル化済みオプション文法が無ければ起動を拒否するため、pin 済みスクリプトが pin なしインタプリタで走ることはありません。`lockfile-hash` はレビュー済み依存集合の記録としてパッケージマニフェストに残してください — マニフェストは検証しますがプロセスは束縛しません。それでも pin されずに残るのは、実行時にロードされるコード（import、Node の `--require`/`--import` ペイロード、プラグイン、ダウンロード）と、スクリプトを直接起動したとき `#!` 行が選ぶインタプリタです — どちらも起動ごとに `code_identity.mutable` に列挙され、[ガイド](guide.ja.md#82-ランチャー型起動のピン留めnpxpython--m-など)がこの境界を詳述します。

`--self-test` は、生成した草案に対する任意の診断です。編集済みポリシーファイルを読み込んで検証するコマンドではありません。編集後の確認は[手順 3](#verification)で行います。

<a id="verification"></a>

## 3. サーバーを動かして拒否を読む

検証用のデータとして、許可ディレクトリ内の `hello.txt` と、許可範囲外の無害なファイルを用意します。秘密ファイルを読み書きする試験は不要です。
以下は Linux の読み取り例の起動コマンドです。監査ログの親ディレクトリは、guard を起動するユーザーが書き込める場所に作成しておきます。

```sh
mcp-writ run --dry-run --policy /opt/mcp-config/policy.kdl --audit-log /opt/mcp-logs/dry-run.jsonl -- /opt/mcp-server/my-mcp-server
```

Linux では、ポリシーに `binary-hash`・`entrypoint-hash`・`lockfile-hash` の
いずれかがあると（生成された草案には付きます）、ホスト上の dry-run はサーバーを
専用の PID 名前空間で動かし、セッション終了後にプロセスが残らないようにします。
`mcp-writ` 自体が強制終了された場合も同じです。
ファイル・ネットワーク・ユーザー ID はホストのままですが、その中では `sudo` などの
権限昇格は使えません。非特権のユーザー名前空間を許可していないホストでは、起動を
`pinned workload: …` で拒否します。その場合は `plan` と、サンドボックスありの
`run` で確認してください。

Windows の例なら、PowerShell で次のように指定します。

```powershell
mcp-writ run --dry-run --policy C:/mcp/config/policy.windows.kdl --audit-log C:/mcp/logs/dry-run.jsonl -- C:/mcp/server/my-mcp-server.exe
```

これらを端末で起動しただけではツール検査は行われません。MCP クライアントの stdio 起動設定を guard に切り替え、そのクライアントで `tools/list` を取得してからツールを呼び出します。各クライアントに渡す
`command` / `args` / `env` の形は[クライアント設定](../README.ja.md#クライアント設定)
を参照してください（VS Code では `mcpServers` の代わりにトップレベルの
`servers` キーを使います）。
クライアントが PATH 上の `mcp-writ` を見つけられない場合は、`command` に実行ファイルの絶対パスを指定します。
複数の `server` を含むポリシーでは `--server files` などを指定します。これは KDL 内の名前であり、クライアント側の表示名ではありません。

### ドライランで確認すること

ドライランは、OS サンドボックスを無効にしてサーバーを実行し、通常は拒否されるツール呼び出しも転送します。サンドボックスなしで実行されるため、ファイル変更や通信などの副作用が起こり得ます。検証用データで実施してください。
設定した `--fail-on` の閾値に達するマニフェスト検査やハッシュ不一致は、引き続きセッションの停止要因となり得ます。

以下は、対応するツールを実装したサーバーで確認する操作です。未実装ツールに対するサーバー自身のエラーを、guard による拒否とは数えません。

| 呼び出し | 通常起動で期待する結果 |
|---|---|
| `read_file` に `/srv/mcp-data/public/hello.txt` | 成功 |
| `read_file` に `/srv/mcp-data/outside.txt` | guard が拒否 |
| `read_file` にパスを渡さない | guard が拒否 |
| ポリシーで拒否した `write_file` / `exec_shell` | guard が拒否 |
| 書き込み例の `write_file` に `output/result.txt` の絶対パス | 成功。`public` 内への書き込みは guard が拒否 |
| API 例の `fetch_url` に許可ホスト／別ホストの URL | 許可ホストは RPC 検査を通過し、別ホストは guard が拒否 |
| `tools/list` | ポリシーで許可したツールのみが一覧に出る。拒否・未記載のツールは隠される |

Windows では表のファイルパスを `C:/mcp/data/...` に読み替えます。API の RPC 検査通過と、認証や通信を含むリクエスト全体の成功は分けて確認します。

通常起動では `tools/list` 自体もフィルタされ、クライアントにはポリシーで許可したツールだけが見えます。ドライランでは広告された全件が転送され、代わりに `action: "observed"` の `tools_list.filtered` イベントが記録されます。あとから許可を広げた場合は、クライアントに `tools/list` を再取得させてください — 以前に取得した一覧に新たに許可したツールが自動で増えることはありません。

### 監査ログを読む

監査ログでは `event_type`、`action`、`target_tool`、`details` を確認します。以下は説明用に必要なフィールドだけを抜き出した例です。

```json
{"event_type":"tool_call.denied","action":"observed","target_tool":"read_file","details":"path '...' not in tool fs allowed paths"}
```

`action="observed"` はドライランで違反を転送した記録です。ツールから結果が返っていても、ポリシー上は許可されていないことがあります。
正当な操作だけを通せるように、`details` に対応するツール・パス・ホストの設定を修正します。

<a id="troubleshooting"></a>

### 拒否理由から設定箇所を調べる

| 症状・メッセージ | 確認する箇所 |
|---|---|
| `tool not found in policy` / `tool is not allowed` | 実際のツール名、選択した `server`、`deny=#true`。草案のツール一覧が空でないか |
| `filesystem-restricted tool is missing a path target` | 引数名と構造。パス不要なら、専用の `allow none=#true` + `require-path #false` を使う |
| `not in tool fs allowed paths` | ツールの実効許可リスト、絶対パス、シンボリックリンクの解決先。`defaults` の追加だけで直るとは限らない |
| `network-restricted tool is missing a url/host target` / `not in tool network allowed hosts` | ツールの実際の引数と `tool.network`。固定接続先が引数にないケースも確認する |
| `Error loading policy` / `side_effect` の整合エラー | KDL の型、重複ツール、継承した書き込み権限やネットワーク指定。bool は `#true` / `#false` |
| `--audit-log <path> is required` / ログを開けない | `logging.fail_closed` は既定で有効。ログパス、親ディレクトリ、書き込み権限を確認する |
| Linux で `syscalls.allowed must include execve` | 起動用 syscall の明示許可。RPC の `exec_shell` 許可とは別 |
| 通常起動だけが失敗する／サーバー内で `EACCES`・`EPERM` | 実行ファイル、依存ライブラリ、データ、出力先、syscall。ドライランの成功だけでは OS 制限を検証できない |
| Windows でホスト許可リストの読み込みエラー | OS の通信設定と `tool.network` を分ける。[API 例](#api-access)を参照 |
| macOS で `macOS SBPL cannot pin remote host` | deny-all モードで指定できるのは loopback TCP ポートのみ。ホスト検査は `tool.network` へ移して OS の通信を開くか、deny-all を使う |
| `declares per-tool syscalls, which are not enforced` | syscall 規則は `defaults.syscalls` へ移す。プロセス共通かつ Linux 専用 |
| `CC-...` のマニフェスト指摘／ツール定義のハッシュ不一致 | サーバーの説明・スキーマ・バージョンの変化。ファイル権限を広げても解消しない |

<a id="editing"></a>

## 4. 確認した条項だけを足す

監査ログで読んだ拒否は、それぞれ 1 つの設定箇所に対応します。動かした操作が
実際に必要とした条項だけを足します — たとえば、次のような設定だけが出ても、
読む場所の制限や OS の起動権限は完成していません。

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

設定は次の役割に分けて編集します。

| 場所 | 設定する内容 |
|---|---|
| `defaults.filesystem` | サーバープロセスが実際に開くファイル。起動用とデータ用のパス、読み取り／読み書きを指定する |
| `defaults.syscalls` | Linux のプロセス全体に適用する seccomp 許可リスト。macOS／Windows では未適用 |
| `defaults.network` | 共通のネットワーク設定。OS ごとの強制範囲には違いがある — [OS 別の適用範囲](guide.ja.md#os-別の適用範囲)を参照 |
| `server` 内の `tool` | 許可するツールと、その RPC 引数に許すパス・ホスト・スキーマ |

Windows と macOS の OS 用ファイル権限はグローバル設定からのみ付与されます。Linux では許可ツールのファイル権限も Landlock に加わります。
いずれもプロセス全体の権限です。ツールごとに OS サンドボックスが切り替わるわけではありません。共通の起動権限を明示し、各ツールの引数は必要な範囲へ絞ります。

### 継承と上書き

ツールの設定は `defaults → profile → server-defaults → tool` の順で合成されます。
`filesystem` や `network` で後の層に許可リストを書くと、それ以前の許可リストを置き換えます。単純な追記ではありません。
許可を省略した場合は継承し、明示的な拒否は蓄積します。上位の `allow` で既存の `deny` を解除することはできません。

たとえば起動用に `/opt/mcp-server/**` を許可していても、`read_file` の `filesystem` に `/srv/mcp-data/public/**` だけを書くと、そのツールの RPC 引数は後者に絞られます。
継承したパス許可を空にしたい場合は `allow none=#true` を使います。空の `filesystem {}` だけでは許可リストの消去になりません。

ファイル単位の合成でも同じ順序が適用されます。`extends` は基底ファイルを現ファイルの下にマージし、`include` は追加ファイルをマージし、条件に合った `when` ブロックが最後に適用されます。各ステップでは後の宣言が下記の規則で優先します — ただし意図的な例外が 1 つあります。条件に合った `when` ブロックは allow リストを*丸ごと置換*します（環境固有の決定であり、蓄積される層ではないため）。`extends`/`include` が和集合を取る場面でも同様です。

#### フィールドごとの合成規則

| フィールド | 後の宣言に対する規則 |
|---|---|
| `defaults.filesystem` allow | `extends`/`include` では**和集合** — 条件に合った `when` ブロックは allow 側全体を**置換** |
| `defaults.filesystem` deny | 和集合。allow パスを包含する deny はその allow を取り除く |
| `defaults.filesystem` `secret-overlay` | 設定（`filesystem` 自体が宣言された場合のみ） |
| `defaults.syscalls` allow | **置換** — 後の allow リストが先行するリスト全体を捨てる（v1/v2 では `defaults.syscalls` 内で `deny` は不正な構文） |
| `defaults.environment` | 置換 — `restrict`・`inherit-parent`・allow リストが一体で移る |
| `defaults.network` allow（`host=`/`cidr=`/rules） | **置換** — allow が 1 つでも宣言されると先行する allow 側全体を置き換える |
| `defaults.network` deny | 和集合。deny 優先がそれを包含する allow を取り除く |
| `defaults.network` `nat64` | 宣言時に置換。空の `nat64` ノードは継承済み集合を空にし、省略時は変更しない |
| `defaults.network` posture（`deny-all-others`）、`inbound` | そのプロパティが宣言された場合のみ設定 |
| `logging`、`sandbox`、`confused_deputy_protection`、`trajectory` | 設定 — 宣言されるとブロック全体が置き換わる |
| `transport` | 宣言された場合に設定 |
| tool `deny` | 固定 — 一度拒否されたツールは拒否のまま |
| tool `filesystem` allow | 宣言時に**置換**。`allow none=#true` はリストを空にする |
| tool `filesystem` deny | 和集合。deny が包含する allow を取り除く |
| tool `filesystem` `require-path` | 宣言時に設定 |
| tool `syscalls` allow | 非空のとき**置換**。deny は和集合（ツール単位 `syscalls` 自体は全バージョンで読み込み時に拒否） |
| tool `network` allow | 宣言時に**置換**。deny は和集合 |
| tool `side_effect` / `args_schema` / `input_responses` / `deputy` / `process` | 宣言時に設定 |

最も誤解されやすい帰結は 2 つです。`defaults.syscalls` の allow と `defaults.network` の allow は追記ではなく*置換*です — syscall を 3 つ足すだけの子ファイルでも、親が許可した全項目（起動に必要な `execve`/`execveat` を含む）を黙って捨てます。後のファイルが継承済み項目を置換したときはローダーが警告します（「child.kdl が base.kdl の N 件を置換」）。`MCP_WRIT_REPLACE_MODE=refuse`（別名 `strict`）は警告を読み込みエラーに変え、`off` は黙らせます。変更を採用する前に [`mcp-writ policy resolve`](guide.ja.md#416-policy--合成ポリシーの検査) で実効ポリシーと各フィールドを書いたファイル・行を確認してください。

#### `policy version=3` — 既定は追加、置換は明示

バージョン 3 が変えるのは合成の規則であり、各ブロックの文法ではありません。上の表で**置換**となっている allow リストは、`policy version=3` ではすべて**和集合**になります。置き換えたい宣言だけが、ブロックに `replace=#true` を書きます:

```kdl
policy version=3

defaults {
    syscalls {
        allow "read" "execve"
        deny "io_uring_setup"          // v3: 和集合化した allow を狭める唯一の手段
    }
    network replace=#true {           // v2 式の置換へ明示的に戻す
        allow host="api.example.com"
    }
}
```

| フィールド | v3 での後の宣言に対する規則 |
|---|---|
| すべての allow 側 — `defaults.syscalls`、`defaults.network`、tool `filesystem`/`network`/`syscalls`、profile と `server-defaults` の各層、`extends`/`include`/`when` のマージ | **和集合**。ブロックに `replace=#true` を書くと蓄積済みの allow 側を置換する（空リストへの置換も可） |
| すべての deny 側 | どのバージョンでも和集合。deny 優先がそれを包含する allow を取り除く |
| `defaults.syscalls` の `deny` | **v3 の新機能** — 祖先が許可した syscall を外す唯一の手段。項目は蓄積し、allow 側とマージされる場所すべてで allow を取り除きます。seccomp フィルタは拒否名を決して許可しません |
| `allow none=#true` | v3 では同じブロックに `replace=#true` の併記が必須 — 単独の `none` は継承済み許可と和集合して消去にならないため、読み込み時に拒否されます |
| `defaults.network` の `nat64` | 変更なし — 宣言済み集合は継承済み集合を置換し、空の宣言は空へ置換し、省略時は継承します |
| `defaults.environment`、`defaults.network` の posture/`inbound`、`secret-overlay`、`logging`、`sandbox`、`transport`、tool `side_effect`/`args_schema`/`input_responses`/`deputy`/`process`、tool `deny` | 変更なし — 上の表どおりの設定／固定の意味 |

`replace=#false` や省略は追加動作のままです。このプロパティは v3 の宣言です — v2 の文書に書くと拒否され、v1/v2 しか読めない旧版バイナリに v3 の文書を渡してもバージョン検証で拒否されます。v2 の規則で黙って読まれることはありません。

v3 ではツールの各層が `defaults → profile(複数可) → server-defaults → tool` の順に加算的に合成されます。各層の allow 側は蓄積済みの集合に追加され、その層のブロックが `replace=#true` を持つときだけ、それ以前を消去します。

v2 の文書を移行するには `policy version` を `3` に上げてから `mcp-writ policy resolve --policy <file> --version-diff` を実行してください — 同じ文書を両方の規則バージョンで解決し、動く実効フィールドをすべて列挙するため、v2 の暗黙の置換が捨てていた許可を、挙動が変わる前に確認できます。差分で意図した絞り込みが見えた箇所には `replace=#true` を、継承した syscall を外したい箇所には `deny` を追加します。

#### `policy version=4` — ワーカーごとの権限（先行版）

バージョン 3 まではサーバーの全ツールが1つのプロセスで動くため、OS はどのツールにも全ツールの権限の合計を与えます。ある許可が、それを宣言していないツールにも届く場合（Linux のみ。他の OS にはツールのパスが渡りません）と、ツールが読み取りだけを許したパスに `defaults.filesystem` が書き込みを許す場合は、読み込み時にツールとパスを示して警告します（`tool-union`）。判定は変わりません。

既存のポリシーを書き換える手順は[ポリシーを v4 へ移行する](policy-v4-migration.ja.md)にあります。

バージョン 4 では、プロセス（*ワーカー*）を共有してよいツールを宣言します。**このビルドが v4 のポリシーを起動するのは、次をすべて満たす場合だけです。** 満たさなければ、`run` とコンテナ系のコマンドは理由を示して停止します。その場合も、`check` と `plan` で構成を調べられます。

- 1ワーカーで足りる（全ツールの権限が同じか、`workers "shared"` で権限の合計を認めている）。または、ワーカー同士を分離できる（下記）。
- ツールごとに書いた `network` を、使う方式が強制できる（下の表）。

`dns-gate` と試作用の起動コマンドが使えるのは v1〜v3 だけです。`generate-policy --self-test` は v4 の草案にも使えます。Auditor の確認は草案のまま行い、Warden の確認はツールを分けずに1つのプロセスで行います。Linux では、これまでと同じく `defaults.syscalls` に `execve` が要ります。次の例は2ワーカーになります。Linux では、`defaults` にサーバーが使う syscall を書けば起動します。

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

| 宣言 | 意味 |
|---|---|
| `runtime { filesystem; network; process }` | 全ワーカーの起動に必要な権限。最上位か `server` に書く。v4 が拒否する `defaults.filesystem`・`defaults.network` の代わりで、ツールの引数の許可にはならない |
| `server` の `runtime` の `filesystem replace=#true`・`network replace=#true` | そのサーバーのワーカーには、このブロックの `allow` だけを渡す。最上位の `runtime` と前の層の `allow` は外れ、`deny` は残る |
| `workers "split"` / `workers "shared"` | 権限の組み合わせごとに1ワーカー、または全ツールで1ワーカー。ファイル・通信・子プロセスの権限がツール間で違えば必須。`control="ツール名"` で、ツール呼び出し以外の要求を処理するワーカーを選ぶ |
| `tool "x" worker="名前"` | `"split"` のとき、同じ名前のツールを1ワーカーにまとめる |
| ツールの `allow`・`deny` の `argument="source"` | その引数だけに効く規則。自分の `allow` を持つ引数には、名前のない `allow` を使わない |
| ツールの `allow` の `argument=#false` | プロセスには必要だが、引数では指定させない |
| ツールの `network { inbound allow=#true }`、`process { allow }` | 接続の待ち受けと子プロセスの起動。書かなければ禁止 |
| ツールか `runtime` の `network { system-certificate-check allow=#true }` | macOS で、宛先を限っていても、証明書の検証を OS に任せられるようにする。Go のプログラムと `pip` に必要。宛先の制限を通らない経路が1つ開く（後述）。ほかの OS では証明書の検証は変わらないが、書いたツールと書いていないツールが別のワーカーになることがあるのは同じ |

子プロセスは、`runtime` か、同じワーカーのツールに `process { allow }` がなければ、サーバーは起動できません。スレッドは使えます。許可した場合の子プロセスには、サーバーと同じ制限がかかります。次の点に注意してください。

- `npx`、`uvx`、`uv run`、`npm` などは、サーバーを別のプロセスとして起動します。`node server.js` のようにサーバー本体を直接起動するか、`runtime { process { allow } }` を書いてください。Windows の venv の `python.exe` も、元の Python を別のプロセスとして起動します。元の Python を直接起動すれば許可は要りませんが、venv だけに入れたパッケージは見つかりません。その場合は許可を書いてください。`run` と `plan` は、名前から分かる場合に知らせます。
- Linux では、サーバーが自分自身を別のプログラムに置き換えること（`execve`）はできます。プロセスは増えず、制限も同じです。
- Linux と Windows の AppContainer で動作を確かめました。PSEC は Windows 11 の、macOS は macOS 27.3.1（arm64）の実機1台で確かめました。

ワーカーが複数でも、クライアントからは1つのサーバーに見えます。最初に制御ワーカーが起動し、ツール呼び出し以外のすべてに応答します。他のワーカーは、担当するツールが最初に呼ばれたときに起動するので、その呼び出しは時間がかかります。全ワーカーを起動できるかはセッションの開始前に確かめ、新しいワーカーのツールは、呼び出しを渡す前に制御ワーカーのものと照合します。次の点に注意してください。

- **ワーカーはそれぞれ別のプロセスです。** サーバーがメモリに持つ状態は共有されず、ファイルは共有されます。そうした状態に頼るツールは、同じ `worker` 名にまとめるか、`"shared"` にしてください。
- **ワーカーが予期せず終了すると、セッション全体が終わります。** 起動できないワーカーがあるときは、そのツールの呼び出しだけが失敗します。
- **Linux の native では Landlock ABI 6**（Linux 6.12）が要ります。ワーカー同士がシグナルを送れないようにするためです。`network` の `unix "*"` は、ワーカー同士がつながるので拒否します。mcp-writ を root で動かすと、ワーカーは `CAP_SYS_PTRACE` や `CAP_SYS_ADMIN` など、他のプロセスに届く capability を失います。`CAP_SETPCAP` がなければ起動を拒否します。namespaced では、代わりにワーカーごとに専用のプロセス名前空間を使います。
- **Windows では、ワーカーごとに別の AppContainer を使います。** 一部のワーカーだけに許したパスが、そのパス自身の権限ですべての AppContainer に開いていれば、起動を拒否します。`C:\Windows` や `C:\Program Files` の配下がこれに当たります。これらは読み取りと実行を許しているので、あるワーカーに `exec` を、別のワーカーに読み取りだけを許した場合も拒否します。`MCP_WRIT_WINDOWS_LPAC=1` では、`ALL APPLICATION PACKAGES` への許可は LPAC に届かないので数えず、`ALL RESTRICTED APPLICATION PACKAGES` への許可を数えます。ワーカーが一時フォルダーなど別のフォルダーから移したファイルには、元のフォルダーの権限が残り、他のワーカーは読めません。移す代わりにコピーするか、ツールを同じワーカーにまとめてください。
- **macOS では、ワーカーごとに別のサンドボックス設定を使います。** サーバーのコードがあるフォルダーは、どのワーカーも読めます。その中に他のワーカーだけに許した場所があれば、そこは読めないようにします。その場所にサーバーのコード自体が入っている場合は、起動を拒否します。コードを `runtime` に `mode="exec"` で許すか、データを別の場所に置いてください。サーバーを `node` のような名前だけで指定した場合や、ハッシュで固定した場合は、起動に使う `/bin/bash` も同じ扱いです。スクリプトが `dist` などにあるなら、そのフォルダーだけで足ります。`node_modules` や `package.json` のように、サーバーがプロジェクトからほかにも読み込むものがあれば加えてください。
- **macOS で分離を確かめたのは、実機1台（macOS 27.3.1、arm64）です。** 他の版では試していません。ワーカーは、他のプロセスの引数と環境変数を読めません。フォルダーを丸ごと複製する `clonefile` も使えません。ファイル1つずつなら複製できます。
- **macOS では、`read` や `write` で許した場所のプログラムの起動を止められません。** 起動時に警告します。子プロセスを許さなければ、新しいプロセスとしては起動できません。
- **PSEC で分離を確かめたのは、Windows 11 の実機1台（ビルド 26300）です。** 他の版では試していません。
- **コンテナの中では、`mcp-secure-runner` がワーカーを分けます。** 条件は Linux native と同じで、コンテナが使うカーネルに Landlock ABI 6（Linux 6.12）以上が要ります。サーバーの全プロセスはコンテナの PID 名前空間を共有し、ワーカーが残したプロセスも、遅くともセッションの終わりには止まります。`run-image`、`wrap-image`、`containerize` は、対応していないランナー（`workers-1` がないもの。宛先を限ったツールがあれば、`destinations-1` がないものも）を拒否します。確かめたのは Linux の Docker だけです。Windows コンテナ、Kata、WSL のコンテナ、Apple の `container`、Windows Sandbox では試していません。

**通信は、許したツールのワーカーだけができます。** ツールに `network` の `allow` を書くと、そのワーカーだけが接続できます。次の例では、`fetch` だけが `api.example.com` の 443 番ポートに接続でき、`read_file` はどこにも接続できません。

```kdl
server "files" {
    workers "split"
    tool "read_file" { filesystem { allow "/work/in/**" } }
    tool "fetch" { network { allow host="api.example.com" port=443 } }
}
```

どこまで細かく限れるかは、方式で違います。

| 方式 | ワーカーごとに限れる宛先 | ツールの `inbound allow=#true` |
|---|---|---|
| Linux namespaced | ホスト名、IP アドレス、CIDR、ポート（TCP と UDP） | 拒否 |
| Linux native | TCP のポートだけ（`allow host="*" port=443`）。一緒に `deny` は書けない | 拒否 |
| Linux コンテナ（`run-image`） | ホスト名、IP アドレス、CIDR、ポート（TCP と UDP。下の説明を参照） | 拒否 |
| macOS | ホスト名、IP アドレス、CIDR、ポート（TCP だけ。下の説明を参照） | 全宛先を許し、`deny` がない場合だけ |
| Windows AppContainer | ホスト名、IP アドレス、CIDR、ポート（TCP だけ。下の説明を参照） | 全宛先を許し、`deny` がない場合だけ |
| Windows PSEC | IPv4 アドレス（TCP の全ポート） | 拒否 |

- 1つのワーカーでも規則どおりに起動できなければ、どのワーカーも起動せず、ワーカー名と直し方を示します。`plan` も同じ理由を示し、`worker_plan` の `mechanisms` には4方式それぞれの理由が出ます。
- 宛先の種類を限れない方式で1つのツールだけに通信を許すには、そのツールに `allow host="*"` と書きます。宛先の制限はなくなりますが、ほかのワーカーは通信できないままです。
- Linux と PSEC は `inbound allow=#true` を拒否します。OS で書き分けるには `when environment="…"` を使います。
- Linux コンテナでは、`mcp-secure-runner` が代わりに接続します。宛先を限ったワーカーの `connect` と UDP の送信を1件ずつカーネルがランナーに知らせ、ランナーが宛先を判定して、自分で実行します。プログラム側の対応は要りません。制限が `host="*"` の TCP ポートだけなら、ランナーを通さず Landlock で制限します。
  - コンテナには `--cap-add SYS_PTRACE` が要ります。Docker と Podman では、ポリシーに必要なときだけ `run-image` が付けます。ワーカーには残りません。ほかの方法でイメージを起動する場合は、自分で付けてください。なければ、ランナーは理由を示してサーバーの起動を拒否します。
  - 規則にホスト名を書いたワーカーと、全宛先を許したワーカーでは、ポート 53 に送ったものが、どのサーバー宛てでも、ランナー内にあるそのワーカー専用のネームサーバーに届きます。規則が許す名前だけを本来のサーバーに問い合わせます。それ以外のワーカーでは、ポート 53 もほかのポートと同じ扱いです。答えに含まれるアドレスは、答えの有効期間だけ、そのワーカーにだけ開きます。同じアドレスにある別の名前のサービスにも届くようになります。IPv4 を受け付けない IPv6 ソケット（`IPV6_V6ONLY`）からは、名前を調べられません。
  - 暗号化した名前の問い合わせ（DoT、DoH）は、答えるサーバーへの普通の接続として扱います。そのサーバーを許可していなければ使えません。
  - 次のものは起動時に拒否します。UNIX ソケットの規則、ホスト名の規則と並べて書いたポート 53 の規則、io_uring のシステムコール。
  - 接続していない UDP ソケットは、ポート番号を知っている相手なら誰からでも受信します。制限するのは送信だけです。
  - イメージもコンテナも root で動いていない場合、自分のメモリを他から隠すプログラム（`PR_SET_DUMPABLE`）は接続できません。
  - 確かめたのは Linux（x86-64）の Docker です。root と一般ユーザー、Debian と Alpine の Python で試しました。Podman、Kata、WSL のコンテナ、Apple の `container` では試していません。Windows コンテナでは、ツールに `network` の `allow` があると拒否します。
- macOS では、宛先を限ったワーカーごとに（通信を一切許していない場合と、宛先がこのマシンのポートだけの場合を除く）mcp-writ が専用のプロキシを動かし、宛先を判定して代わりに接続します。ワーカーが自分で外へ接続することは `sandbox-exec` が止めます。そのため次の制約があります。
  - プログラムがプロキシに対応している必要はありません。環境変数 `HTTPS_PROXY` などのプロキシ設定に従うプログラムは、自分でプロキシを使います。従わないプログラムには、mcp-writ が小さなライブラリを読み込ませ、接続をプロキシへ回します。
  - ライブラリを読み込めないプログラムもあります。macOS 付属のもの、Hardened Runtime を有効にして署名し、読み込みを許していないもの、arm64e 向けに作られたものです。これらは、`/usr/bin/curl` のようにプロキシ設定に従う場合だけ接続でき、従わなければ接続に失敗します。サーバー本体がこれに当たる場合は、起動時に警告します。Homebrew 版などを使ってください。`/usr/bin/python3` の場合は、その実体である Command Line Tools の Python がライブラリを読み込めれば、mcp-writ がそちらを直接起動します。
  - ライブラリは、サーバーが起動する子プロセスにも引き継がれます。`npx` がサーバーを起動するときのように、macOS 付属のコマンドやシェルを経由する場合も同じです。そのために、子プロセスを許可したサーバーでは、`PATH` の先頭に mcp-writ のフォルダーが入ります。中には `PATH` 上のプログラムごとに小さなスクリプトがあり、ライブラリを付けて本物を起動します。`which node` は、このスクリプトを示します。引き継がれないのは、macOS 付属のコマンドが、フルパスで指定したプログラム（`/usr/bin/xargs /opt/homebrew/bin/node …` など）や、後から `PATH` の先頭に加えたフォルダー（Python の仮想環境の `activate` など）にあるプログラムを起動する場合だけです。どちらの場合も、シェルが直接起動するなら引き継がれます。ただし、シェルが起動する別のシェル、シェルスクリプト、`#!/usr/bin/env` で始まるスクリプトは除きます。
  - 接続の完了を待たないプログラム（Node.js など）では、許可しない宛先への接続は、つながった直後に切断されたように見えます。ほかのプログラムでは「操作が許可されていない」というエラーになります。
  - 使えるのは TCP だけです。`https://` と `http://` のどちらにも接続できます。UDP は使えず、`proto="udp"` や `proto="any"` の `allow` は起動時に拒否します。
  - ホスト名はプロキシが調べます。ワーカーの中では名前を調べられません。プログラムが名前を調べると、そのプログラムの中だけで名前の代わりになる `198.18.0.0/15` のアドレスが返ります。これは、システムの標準の関数 `getaddrinfo` を使うプログラムの場合です。Bun は別の関数を使うので、`net.connect` に名前を渡すと失敗します。`fetch()` はプロキシ設定に従うので使えます。
  - Go のプログラムや `pip` のように、証明書の検証を macOS に任せるプログラムは、許した宛先にも HTTPS で接続できません。Go では `x509: OSStatus -26276` というエラーになります。必要なツールの `network` に `system-certificate-check allow=#true` を書いてください。

    ```kdl
    tool "fetch" {
        network {
            allow host="api.example.com" port=443
            system-certificate-check allow=#true
        }
    }
    ```

    これを書くと、プロキシを通らない経路が1つ開きます。信頼できるサーバーにだけ書いてください。macOS は証明書を検証するとき、そこに書かれた URL を、どの Web サーバーからでも取りに行きます。どのプログラムに頼まれても同じなので、悪意のあるサーバーは、URL に情報を埋め込んで外に出せます。Node.js、Python の `ssl`、`/usr/bin/curl`、git には要りません。
  - このマシン自身には、`allow host="localhost" port=8080` のようにポートを書いた場合だけ、プロキシを通さずに接続できます。このポートはすべてのループバックアドレスに対して開くため、ループバックアドレスや `localhost` の `deny` を一緒に書くと、起動時に拒否します。
  - Node.js の `fetch` は、`http://[::1]:8080` への要求をプロキシへ送るため、拒否されます。URL には `localhost` か `127.0.0.1` を書いてください。
  - プライベートアドレス（`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16` など）には、`allow cidr="192.168.1.0/24"` のように、アドレスか範囲をポリシーに書いた場合だけ接続できます。ホスト名や `*` の `allow` では、その名前の接続先がプライベートアドレスでも接続できません。リンクローカルアドレスには、どう書いても接続できません。
  - `allow host="*"` に `deny` を加えたワーカーもプロキシを使うため、同じ制約を受けます。この場合は、ポートを書いても、このマシンのループバックアドレスには接続できません。プライベートアドレスにも、アドレスを書いても接続できません。接続させるには、`allow host="*" port=443` のように `*` のポートを限り、`allow cidr="192.168.1.0/24"` を並べて書きます。
- Windows の AppContainer でも、接続を許したワーカーごとに、mcp-writ が専用のプロキシを動かし、宛先を判定して代わりに接続します。全宛先と `inbound allow=#true` の両方を許したワーカーには使いません。ワーカーの AppContainer には通信の権限を1つも付けないので、自分で外へ接続することも、ほかのワーカーのプロキシに接続することもできません。管理者権限は要りません。そのため次の制約があります。この動作は、Windows 11 の1台（ビルド 26300）で確かめました。
  - 接続できるのは、環境変数 `HTTPS_PROXY` などのプロキシ設定に従うプログラムだけです。Node.js の `fetch` と `http`（22.21 か 24.5 以上）、Python の `httpx`、curl、Go などが従います。従わないプログラムの接続は失敗します。
  - 使えるのは TCP だけです。`https://` と `http://` のどちらにも接続できます。UDP は使えず、`proto="udp"` や `proto="any"` の `allow` は起動時に拒否します。`allow host="*"` と書いても TCP だけになり、読み込み時に警告します。
  - ホスト名はプロキシが調べます。ワーカーの中では名前を調べられません。
  - このマシン自身には、`allow host="localhost" port=8080` のようにポートを書いた場合だけ、プロキシを通して接続できます。macOS と違い、`127.0.0.1` などの `deny` を一緒に書けます。`deny` したアドレスには接続できません。
  - Go の標準の HTTP クライアントは、`localhost`、`127.0.0.1`、`[::1]` への要求にはプロキシを使いません。そのため、ポートを許可しても、このマシンには接続できません。プログラムを変更できる場合は、`http.Transport` の `Proxy` に、環境変数 `HTTP_PROXY` の値を渡した `http.ProxyURL` を指定してください。
  - プライベートアドレスの扱いは macOS と同じで、アドレスか範囲をポリシーに書いた場合だけ接続できます。`deny` もポートも付けない `allow host="*"` では、プライベートアドレスにも接続できますが、このマシンのポートには、並べて書いても接続できません。リンクローカルアドレスには、どう書いても接続できません。
  - `MCP_WRIT_WINDOWS_LPAC=1` では、プログラムがソケットを使えないため、起動を拒否します。
- ワーカーを `"shared"` や同じ `worker` 名でまとめると、まとめたツールのすべてが、許した宛先に接続できます。
- PSEC で宛先を1つでも許したワーカーは、DNS の問い合わせを宛先によらず出せます。

広く許可した範囲の一部を、`deny` で除けます。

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

`deny` では、`*` だけの名前は名前1つ、`**` だけの名前は0個以上のフォルダーを表します。名前の中では、`*` は0文字以上、`?` は1文字です（macOS の `?` は、続く ASCII 以外の文字にも当たります）。`/srv/*.pem` は `/srv` の直下のファイル、`/srv/**/*.pem` は配下すべてのファイルを指します。当たった場所は、その配下も含めて拒否します。名前を変えたファイルには当たりません。Windows の `/**/.env` は、作業ディレクトリがあるドライブだけが対象です。許可したパスがあるドライブごとに、`C:/**/.env` のように書いてください。

拒否した場所は、OS が開かせません。名前は一覧に見えることがあります。`deny` は、順序や範囲の広さによらず `allow` に優先します。そのため、拒否した範囲の一部だけを許可することはできません。次の点に注意してください。

- **Linux と AppContainer では、中身に1つずつ許可を付けます。** 対象は、`allow` の起点から、拒否する場所の親までのフォルダーです（`/srv` と、`/srv/app/.env` なら `/srv/app`）。その直下に起動後に増えたファイルは開けません。多くのエディターのように、別のファイルへの置き換えで保存したファイルも同じです。`mode="write"` でも、直下では既存のファイルの上書きだけができ、作成と名前の変更はできません。避けるには、秘密を許可範囲の外に置くか、書き込み先を別のフォルダーに分けます。
- **起動後にできた場所**は、綴りどおりに書いた `deny` なら Linux で拒否します。`/**/.env` や `*.pem` のようなワイルドカードでは、サーバーが開ける場合があり、`check` と `plan` がその `deny` を「条件つき」（conditional）と示します。引数での指定は、どの場合も Auditor が拒否します。
- **拒否したファイルの別名（ハードリンク）** が許可範囲にあれば、起動を拒否します。拒否したファイルに別名があり、許可範囲に一覧を読めないフォルダーがある場合も、そこに別名がないと確かめられないので拒否します。macOS の `workers "split"` では、他のツールだけに許したファイルがサーバーのコードのフォルダーの中にある場合も、同じように調べます。
- **`/proc` と `/sys`** の中は分けられません。中を名指しした `deny` が `allow` に届けば、読み込み時に拒否します。場所を限らないワイルドカードでは、そこでは守れないことを `check` と `plan` が示します。
- **範囲が大きいと、起動が遅くなります。** Linux で1つずつ付ける許可が 100,000 件、調べる件数が 262,144 件、調べる時間が 10 秒のどれかを超えると、件数の多いフォルダーを示して起動を拒否します。`plan` は4方式それぞれの件数を示します。
- **AppContainer では、ファイル自身の権限が全 AppContainer（ALL APPLICATION PACKAGES）に与えているアクセスを取り消せません。** 拒否した場所や、拒否したフォルダーの配下にそうしたファイルがあれば、起動を拒否します。`allow` の範囲の中で、拒否したフォルダーやその配下に、管理者専用などで mcp-writ が中を見られないものがある場合も、確かめられないので拒否します。`allow` の範囲の外なら、警告だけです。拒否したフォルダーの中にあるリンクの先は、`deny` の対象ではないので調べません。守りたい場所は、それ自体を `deny` に書いてください。
- **Linux、Windows、macOS で試験しました。** PSEC は Windows 11 の、macOS は macOS 27.3.1（arm64）の実機1台で確かめました。
- **PSEC では、名前で書いた `deny` のファイルを、起動中に別のファイルで置き換えられません。** 一時ファイルに書いてから名前を変える方法で保存するエディターでは、保存に失敗します。
- **書き込むツールに読み取りだけを許すと、Windows では応答が返らないことがあります。** 書き込みは拒否されますが、サーバーが再試行を続ける場合があり（例: git の `git_reset`、memory の `create_relations`）、同じプロセスの他のツールも待たされます。使わせないツールは、許可しないでください。

どのワーカー構成でも守れない指定は、読み込み時に拒否します。`runtime` か他ツールの `allow` と重なる `deny` で、同じワーカーにその `deny` を持たないツールがあるもの、名前の中に `**` を書いた `deny`（`**.pem` など。`**/*.pem` と書いてください）、ワイルドカードより後ろに `..` を書いた `deny`、ツールが読み取りだけを許したパスへの `runtime` の書き込み、`exec` と `write` の重なり、末尾の `/**` 以外のワイルドカードを使った `allow`、`extends`・`include` による旧版との混在が該当します。読み取り専用の引数がワーカーの書ける場所を指定できる場合（`write-overlap`）、許可したパスが存在しない場合（`missing-path`）、全宛先を許したワーカーが Windows では TCP しか使えない場合（`tcp-only`）、`deny` が `allow` を丸ごと打ち消している場合（`cancelled-allow`。どの版でも、両方のファイルと行を示します）は警告します。

v1〜v3 では、`*` と `**` は名前全体としてだけワイルドカードになります。`deny "/srv/*.pem"` は `*.pem` という名前のファイル1つを指し、ほかの `.pem` は拒否しません。この判定は変えませんが、読み込み時に警告します（`literal-wildcard`）。

`check` と `plan` は、この構成を `worker_plan` に出します。各ワーカーのツールと権限、権限の由来となった宣言、開かせない場所と接続させない宛先（`denies`。「条件つき」になる方式と、守れない場所も示します）に加え、Linux・macOS・AppContainer・PSEC のそれぞれについて、拒否する理由と、保証できない保護を示します。このビルドが起動しない理由は `launch_refusal` に出ます。起動できるポリシーなら、`plan` はファイルを1回調べ、各方式が書く件数、上限、上限内かどうか（`within`・`over`・`unknown`）を `counts` に示します。`check` はファイルを調べません。

#### 信頼する NAT64 translation prefix

サイト固有 NAT64 をルーティングするネットワークでは、合成された IPv6 表記が実際に到達する IPv4 終端へポリシーを適用できるよう、信頼する translation prefix を `defaults.network` に宣言します:

```kdl
policy version=3

defaults {
    network {
        nat64 "2001:db8:1234:5678::/64"
    }
}
```

これは許可ルールではなく、経路の事実の宣言であり、`policy version=3` が必要です。宣言後は、deny が書かれた IPv6 表記と embedded IPv4 終端の両方に結び付き、protected-endpoint 判定でもその表記を展開し、DNS 由来の grant は下流の enforcement が参照する終端形で発行されます。translation スペリング自体に書かれた `deny host=` は、そのスペリングが指し示す終端に結び付きます — 正確なスペリング、そのすべての suffix バリアント（RFC 6052 の suffix ビットは終端の同一性を持たない）、および plain IPv4 終端は、deny にとって同一の宛先です — したがって変換宛先を拒否する堅牢な方法は依然として IPv4 終端または translation CIDR ですが、スペリングへの正確なリテラルはそれらの弱い形ではありません。allow と grant は終端の権威であり、変換前 IPv6 表記だけに一致する rule は embedded IPv4 終端を許可しません — translation スペリングへの `allow host=` は決してマッチしません — allow はフローが到達する終端だけを判定し、スペリングへのフローは書かれたスペリングではなく embedded 終端へ到達します — したがって embedded IPv4 終端をリテラル/CIDR の allow として書いてください（evaluator はこれを検出すると警告します）。宣言がなければ、同じビット列は見えている IPv6 アドレスとしてだけ扱われます。RFC 6052 で有効な長さは `/32`、`/40`、`/48`、`/56`、`/64`、`/96` です。zero `u` octet（ビット 64–71）はすべての layout で予約され、その位置を横断する layout では embedded IPv4 が `u` octet を挟んで分割されます。`u` octet が非 zero の `/96` prefix は拒否されます。合成 translation になり得ない空間 — unspecified/loopback（有意ビットがすべて zero の `::`）、multicast（`ff00::/8`）、link-local（`fe80::/10`）、v4-mapped 形（`::ffff:0.0.0.0/96` — カーネルの fold がすでに所有）— にある prefix はロード時に拒否されます。

well-known な `64:ff9b::/96` は、CONNECT-proxy の dial と protected-endpoint 判定では常に展開されます。supervised-connect、namespaced-packet、cgroup-eBPF の各経路では、その経路だけでは deployment の事実を判断できないため、operator が宣言した場合にだけ routed translation space として扱います。well-known embedding と重複できるのは同一の `/96` 宣言だけであり、それより広い重複 prefix は曖昧なものとして拒否されます。後の文書または条件に合った `when` ブロックが `nat64` を宣言すると継承済み集合を置換します。`nat64` を宣言しない network ブロックは、その集合を変更しません。NAT64 認識を持たない branch へ展開するには、prefix 引数を持たない空の `nat64` 宣言を、その network ブロック内で唯一の `nat64` ノードとして書きます。これは継承済み集合を空集合で置換します。

`profile` はトップレベルで宣言する、名前付きの再利用可能なツール層です:

```kdl
profile "net-reader" {
    network {
        allow host="api.example.com"
    }
}

server "files" {
    tool "fetch" profile="net-reader"        // プロパティ形式
    tool "get" { profile "net-reader" }      // 子ノード形式（`profiles` も別名として受理）
}
```

v1/v2 では各参照はプロファイル名をちょうど 1 つ取ります — `profile "a" "b"` や子ノードへの余分な引数・属性は曖昧であり、スキーマ v2 では読み込み時に拒否、v1 では警告されます。`policy version=3` では子ノード形式に複数の名前を書け、その層は宣言順に和集合として合成されます（`profile "a" "b"` は `a`、続いて `b` を適用）。プロパティ形式と子ノード形式の併用、`profile` と `profiles` の兄弟併記は常にエラーです。存在しないプロファイル名の参照も読み込みに失敗します。

<a id="linux-read-only"></a>

### 編集後の例: Linux でファイルを読む

以下は、サーバーを `/opt/mcp-server/` に置き、`read_file` に `/srv/mcp-data/public/` だけを読ませる例です。`policy.kdl` に保存します。
ライブラリの配置と必要 syscall はサーバー・CPU・ランタイムに合わせて確認してください。この syscall リストは出発点であり、すべての Python/Node/Go サーバーで起動できる一覧ではありません。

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

`mode="write"` は読み書き、省略時の `mode="read"` は読み取り用です。
`side_effect="read_only"` は設定の整合性を検査し、ホスト／URL 引数も拒否しますが、サーバー内部の処理が本当に読み取りだけかを証明するものではありません。

Linux の通常起動には `execve` の許可が必要です（起動エントリポイントが発行するのは `execve` であり、`execveat` では肩代わりできません）。その許可は子プロセスにも残るため、`exec_shell` の RPC 拒否とは区別します。
インタープリターで起動する場合は、その実行ファイル・標準ライブラリ・依存パッケージにも読み取り権限が必要です。例の `/opt/mcp-server/**` だけでは、別の場所にある Python や Node の実行環境を許可したことにはなりません。
ネイティブ ELF / Mach-O の syscall 候補は `mcp-writ inspect --format json /opt/mcp-server/my-mcp-server` で調べられます。実行経路や動的ライブラリのすべてを静的解析だけで網羅できるわけではないため、通常起動で確認します。

親ディレクトリ全体を許可してから、その下の秘密ディレクトリだけを `deny` で除く設定は、Landlock で表現できず読み込み時に拒否されます。許可してよいディレクトリを分けて列挙してください。

<a id="recipes"></a>

## 5. 用途に合わせて設定を変える

<a id="write-output"></a>

### 専用ディレクトリへの書き込み

上の Linux 例の `defaults.filesystem` に、次の 1 行を追加します。既存の読み取り許可は残します。

```kdl
allow "/srv/mcp-data/output/**" mode="write"
```

`tool "write_file" deny=#true` を次のブロックに置き換えます。同名のツールを追加して重複させないでください。

```kdl
tool "write_file" side_effect="write" {
    filesystem {
        allow "/srv/mcp-data/output/**" mode="write"
    }
}
```

`side_effect="write"` だけでは書き込み権限は増えません。`mode="write"` と、実際に必要な書き込み syscall を確認します。
この設定では `read_file` の RPC 対象は引き続き `public` 内だけですが、サーバープロセス全体は `output` へ書き込めます。

<a id="windows-files"></a>

### Windows でファイルを読み書きする

以下は、実行ファイルと依存ファイルが `C:/mcp/server/` にあり、データを `C:/mcp/data/` に置く場合の独立したポリシーです。`policy.windows.kdl` として保存できます。
別の場所にインストールしたランタイムを使う場合は、その実体のパスもグローバルの読み取り許可へ追加します。Linux の syscall 一覧は AppContainer には使いません。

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

パス照合は大文字小文字を区別しません。`/srv/...` のような Linux のパスを `C:/...` に自動変換することはありません。
AppContainer 用の ACL を設定できる、実行ユーザーが管理するディレクトリを使ってください。

<a id="api-access"></a>

### 外部 API へ接続する

次は Windows 用の独立した例です。`fetch_url` が `{"url":"https://api.example.com/status"}` のような引数を取ることを想定します。ホスト名とツール名を実際のものに置き換え、`policy.api.kdl` に保存します。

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

Windows の AppContainer はホスト単位の通信制限を行えないため、ここでは OS の通信を開き、Auditor が RPC 引数のホストを制限します。
`defaults.network` のホスト許可リストと `deny host="*"` の併用は Windows では読み込みエラーになります。
この例はサーバー内部の任意の接続先やリダイレクト先まで制限するものではありません。ホスト検査は URL のスキームやポートの制限でもありません。

ツール単位の `network` ブロックに書けるのは `allow`/`deny` の通常規則だけです — `host="*"` は姿勢ではなくワイルドカード規則で、`tool.network` 内の `deny host="*"` は同じブロックの `allow` エントリより先に評価され、すべてを覆います。閉じた宛先許可リストは `allow` エントリだけで書きます — 許可リストに載らない宛先は既定で拒否されます — `deny` エントリはワイルドカード許可からの例外を切り出すために使います（例: `allow host="*.example.com"` と `deny host="bad.example.com"`）。`deny host="*"` を `allow` エントリと同居させると、覆われる許可リストを指名する警告が読み込み時に出され、`check` の `warnings[]` にも載ります — その deny は削除してください。

Linux へ移す場合は、ファイルパスと起動用 syscall を合わせ、必要な `socket` / `connect` なども確認します。TLS 通信では証明書、DNS 設定などの読み取りが必要になることがあります。
`allow host="443"` のようなポートのみのエントリは、そのポートへの任意の宛先を許す Landlock 規則になり、ホスト名のエントリは警告付きでスキップされ Auditor のみの規則として残ります。
macOS では、deny-all モードで指定できるのは loopback の TCP ポートだけで、リモートホスト名は spawn を失敗させます。

ホスト名ではなく IP リテラルの宛先に照合するには、IP 層の属性 `allow cidr="ADDR/PREFIX"`（および `deny cidr=`）を使います。`cidr` ルールは `host=` の名前ルールとは別に保持され、ホストビットをマスクして正規化され、Auditor が IP リテラル引数に対して評価します。`deny cidr=` はホスト名にはマッチしません（Auditor は名前を解決しない）— `allow cidr=` と `allow host=` のリテラルエントリを制約するもので、`allow host=` の名前エントリを上書きしません。`allow host=` の IP リテラルも `/32`/`/128` ルールとして IP 層に届きます。現在の native spawn で宛先を OS 層に強制できるのは `--windows-mechanism psec`（IPv4 `/32` のみ）だけです。`mcp-writ plan` の `plan.egress_layers` が各ルールの届く層を報告します。

スキーマ v2 では `allow unix=` も使えます — 制限された Linux ネイティブ経路向けの AF_UNIX opt-in です。`deny host="*"` 下では seccomp のファミリ固定が AF_UNIX を完全に閉じるため、docker.sock や PostgreSQL のように正当に unix ソケットを使うサーバーはここで再許可します。`"*"` はどのカーネルでもファミリ全体を開き、絶対ソケットパスは Landlock `ResolveUnix`（ABI v9・カーネル 7.1）でスコープされた接続指向 unix ソケットのみを再許可します — 古いカーネルではファミリを黙って開かず選択時に拒否します。パス形式による制限は、サンドボックス化された Landlock ドメインの外で作られたサーバーソケットに適用され、起動時に存在するソケット inode に許可をピン留めします — 同じディレクトリの兄弟や子孫にあるソケットは拒否されたままで、起動時に存在しない場合やソケットでない場合は fail-closed にスキップされ、後で同じパスに作り直されたソケットは対象外です。同一またはより深い入れ子ドメインで作られたサーバーソケットは、このパス検査なしで到達できます — Landlock はドメイン内 IPC を分離しません。`unix=` は許可専用で `proto=`/`port=` を取らず、Linux 以外のターゲットでは読み込み時に、ファミリ固定が絶対の namespaced 経路では選択時に拒否されます。

`host=` ルールは `mcp-writ dns-gate` リゾルバ（[ガイド](guide.ja.md#49-dns-gate--ポリシー評価-dns-リゾルバ)参照）の名前ポリシーとしても機能します。稼働中のゲートへ向けられたワークロードは許可名のみを解決でき、Auditor と同じワイルドカード・deny 優先の意味論で、拒否は `NXDOMAIN`/`REFUSED` と `sandbox.network_denied` レコードになります。応答アドレスは TTL スコープの動的許可リストに入り、IP 層 consumer が利用します。ゲートは opt-in です — ワークロードのリゾルバを繋ぎ換える経路はないため、名前層の網羅はリゾルバが実際にゲートへ向いている場所に限られ、ゲートを迂回するワークロード（DoH・ハードコードされたリゾルバ・IP リテラル接続）には名前層の強制が届きません。
OS と RPC の両方のネットワーク制約は [OS 別の適用範囲](guide.ja.md#os-別の適用範囲)と[リファレンス](guide.ja.md#フィールドリファレンス)を参照してください。

固定の API を使い、引数に URL・ホストがないツールには、この `tool.network` 例をそのまま使えません。ホストがない呼び出しも拒否されるためです。引数に存在しない接続先を Auditor で検証できるとは扱わず、サーバー実装と OS／実行環境側の通信制御を検討します。

### サーバーへ渡す環境変数を絞る

既定では子プロセスのサーバーは制限された環境で動きます — クライアントが `env` 設定で渡した変数（API キーなど）やシェルに存在する変数は継承しません。渡す変数を限定するには、`defaults.environment` に許可リストを宣言します。

```kdl
defaults {
    environment {
        allow "MEMORY_FILE_PATH"
    }
}
```

`environment` ノードの有無に関わらず — `inherit-parent` を宣言しない限り — 子プロセスが受け取るのは次だけです。

- `PATH`（親に存在する場合）
- Windows のシステム変数（`SYSTEMROOT`、`WINDIR`、`PATHEXT`、`COMSPEC`、`SYSTEMDRIVE`、`LOCALAPPDATA`。Windows のみ）
- `TMPDIR` / `TMP` / `TEMP`（起動経路が専用一時ディレクトリを割り当てた場合のみ、その場所に上書き — macOS のサンドボックス化 spawn、self-test、live discovery が該当。Windows では AppContainer が一時変数をコンテナ専用の `AC\Temp` に再割り当てする）。それ以外の実行では一時ディレクトリ変数は一切注入されない
- `allow` で列挙した各変数 — 親の環境から値をコピー。列挙しても親に存在しない名前は子でも未設定のまま

それ以外の変数はすべて落とされるため、クライアントの `env` で渡した値（API キーやトークン）は明示的に列挙しない限りサーバーへ届きません。親環境の全継承は意図的なダウングレードであり、宣言が必要です: `environment { inherit-parent #true }` と書くと親の環境がそのまま渡されます — 親環境に届く秘密はワークロードにも届きます — この opt-in は `server.connected` の監査レコードと起動レポートに記録されます。`inherit-parent` と `allow` の併用はできません。

`extends` では、継承側ファイルに宣言した `environment` ノードが制限の姿勢にも名前一覧にも権威を持ちます: その `allow` リストは継承元の一覧を全置換し（空の `environment {}` が継承した名前をすべて取り消す正規の手段）、`inherit-parent #true` の宣言は継承した制限を緩めます（継承側ファイルが自ら選ぶ必要がある、記録されるダウングレードです）。条件が一致した `when` ブロック内の `environment` ノードにも同じ規則が適用されます。ノードを書かなければ継承した姿勢と一覧がそのまま残ります。

`sandbox tmpdir=` というノブは存在せず、一時変数の値は起動経路で異なります。通常の Linux/Windows 実行では制限下の子に `TMPDIR`/`TMP`/`TEMP` が渡らないため、ランタイムは組み込みの既定（例えば `/tmp`、Windows ではプロファイルの `AppData\Local\Temp`。書き込みには `defaults.filesystem` の許可が必要）にフォールバックします。代わりに親の一時ディレクトリを使わせるには `TMPDIR`/`TMP`/`TEMP` を allowlist に列挙して親の値を継承し、そのパスへの書き込み許可を filesystem ポリシーで付与してください。Windows の AppContainer 起動では `CreateProcessW` が一時変数をコンテナ専用の `Packages\<name>\AC\Temp` に再割り当てするため常に注入され、そのパスへの書き込みはコンテナトークンに固有でポリシー許可は不要です。

列挙した名前の照合は Windows では大文字小文字を区別しません（`allow "path"` は `PATH` を渡します）。Linux/macOS では完全一致です。

上の例は `@modelcontextprotocol/server-memory` が必要とする形です。このサーバーは `MEMORY_FILE_PATH` でデータファイルの場所を決め、未設定のときは自身のパッケージ内の `memory.jsonl` にフォールバックします — サンドボックス内ではパッケージディレクトリが書き込み不可のため通常失敗します。`defaults.environment` に `MEMORY_FILE_PATH` を列挙し（クライアントの `env` や親シェルで値を設定して）、設定した場所が届くようにします。

環境変数の制限は OS サンドボックスではなく起動契約の一部です: Linux・macOS・Windows で同一に適用され、`--dry-run` や `MCP_WRIT_SKIP_SANDBOX=1` の実行でも有効です。`environment` はプロセス共通の `defaults` 設定であり、`tool`・`profile`・`server-defaults` 配下での宣言は読み込み時に拒否されます。

<a id="pathless"></a>

### パスを受け取らないツール

計算や echo などのツールでは、起動用のファイル許可を継承すると、パス引数を要求されることがあります。
`generate-policy` の草案は対処済みです。自分で書くポリシーには次のブロックが要ります。
ファイル用ポリシーの `server` 内に追加する例は次のとおりです。

```kdl
tool "echo" side_effect="read_only" {
    filesystem {
        allow none=#true
        require-path #false
    }
}
```

これで `{"message":"hello"}` のようなパスなし引数を許可し、持ち込まれたパスは拒否します。`require-path #false` は、空の許可リストと組み合わせる場合にだけ使えます。

引数がパスターゲットとして扱われるのは、値がパスらしい場合（`/abs`、`../rel`、`file:///x`）か、キー名がパスフィールドの場合です — `xpath`・`jsonPath` 系の細かい判定を含む分類規則の全容は[何が分類され、何が拒否されるか](#argument-classification)にあります。意図しないパスで拒否されたときはツールの引数名を確認してください。自由記述しか運ばない欄が未認識フィールド拒否に引っかかり続ける場合は[自由記述の欄の宣言](#declaring-opaque-argument-fields)を参照してください。
親のネットワーク許可も継承するので、この例をネットワークが開いたポリシーへ移すときは `tool.network` も見直してください。

### 引数の形式を制限する

パス制限に加え、引数の型や必須項目を検査する場合は、ツールに `args_schema` を指定します。
Linux 例の `server "files"` 内の既存の `read_file` を、次のブロックに置き換えます。Windows ではパスを対応する `C:/mcp/data/...` に変えてください。

```kdl
tool "read_file" side_effect="read_only" args_schema="@schemas/read-file.json" {
    filesystem {
        allow "/srv/mcp-data/public/**" mode="read"
    }
}
```

ポリシーと同じディレクトリの `schemas/read-file.json` に次を保存します。`@` の相対パスは、その参照を書いたポリシーファイル（`include` されたファイルや一致した `when` ブロックを含む）のディレクトリを基準に解決されます。`policy resolve` と `check` は、これらの読み取りを既定でルートポリシー文書のディレクトリ内に限定します — 絶対パスと `..` は拒否され、canonical な対象がそのディレクトリ外へ出る symlink も拒否されます。スキーマは所属するポリシーツリーのそばに置いてください。管理されたデプロイで意図的に外部のスキーマを共有する場合だけ、検査コマンドへ明示的な opt-in として `--allow-external-schema` を渡してください。

```json
{
  "type": "object",
  "properties": {"path": {"type": "string"}},
  "required": ["path"],
  "additionalProperties": false
}
```

`args_schema` は `params.arguments` の検査です。MRTR の `inputResponses` は別の入力であり、`auto` の既定動作では、スキーマや `side_effect`、実効的な権限制約を持つツールへの入力を拒否します。MRTR が必要なサーバーでは[プロトコルの説明](guide.ja.md#mcp-2026-07-28--2025-11-25--mrtrauditor)を確認してください。

Auditor が強制するのは JSON Schema の一部です。対応キーワードは `type`（単一の型名または型名の配列）、`properties`、`required`、`additionalProperties`、`items`、`enum`、`const`、`minimum`/`maximum`、`exclusiveMinimum`/`exclusiveMaximum`、`multipleOf`、`minLength`/`maxLength`、`pattern`、`minItems`/`maxItems`、`uniqueItems`、`anyOf`/`oneOf`/`allOf`、真偽値スキーマ、および `$defs`/`definitions` 経由で解決する同一文書内 `$ref`（`#` または `#/…`。外部参照は拒否）です。`format`、`description`、`title`、`default`、`examples`、`$schema`、`$id`、`$comment` は注釈として受理されます — draft-2020-12 の既定どおり、`format` は検証しません。スキーマの深さと結合評価には上限があり、悪意あるスキーマや暴走したスキーマでプロキシが停止しないようになっています。

すべての `args_schema` はポリシーのロード時に走査されます。`policy version=2` では、`properties`、`items`、結合子の内部を含め、対応範囲外の構造を持つスキーマは、ツール名とキーワードを示すロードエラーになります。`version=1` のポリシーは警告付きでロードを続け、要求がその構造に届いた時点で呼び出し時のガードが fail-closed で拒否します。`params.arguments` を省略した `tools/call` 要求は `{}` としてスキーマで検証されるため、`required` リストは省略時にも適用され、全項目が省略可能なスキーマは省略を受け付けます。

`generate-policy --live-discovery` がサーバーの `inputSchema` を写すとき、対応範囲外の構造を持つスキーマはドラフトに**コピーされません**。`args_schema` プロパティは省略され、`// REVIEW` コメントが手書きスキーマの記入箇所を示します — `MCP_WRIT_REVIEW_MODE=refuse` では、そのマーカーが解消されるまでドラフトはロードできません。

### MCP 通過規則（スキーマ v2）

`server` 内の `mcp` ブロックは、ツール許可とは独立した MCP 通過規則です。`allow` / `deny` にメソッド名を書き、`protocol=`（`"2025-11-25"` / `"2026-07-28"`）と `direction=`（`"c2s"` / `"s2c"`）で適用範囲を絞れます。`allow` の子ノード `uri` は `resources/read`・`resources/subscribe`・`resources/unsubscribe`・`subscriptions/listen`（`filter "resourceSubscriptions"` と併記必須）にだけ置け、`filter` は `subscriptions/listen` にだけ置けます。

```kdl
policy version=2
server "docs" {
    tool "search"
    mcp {
        // uri 子ノードは完全一致のリテラル（グロブではない）
        allow "resources/read" {
            uri "file:///srv/docs/guide.txt"
        }
        deny "sampling/createMessage"
    }
}
```

ルールが対象にできるのはメソッド台帳に登録された名前だけで、同じ（版・方向・種別）の組を複数のルールが覆う記述は読み込み時に拒否されます。`deny` は `allow` に優先し、継承・`include`・`when` 経由のマージでも同じ解決になります。

注意点は 2 つです。`mcp` ブロックは `policy version=2` でのみ受理され、v1 のポリシーに書くと読み込みエラーになります。配置も厳格で、`server` の直接の子以外（トップレベル、`defaults`、`profile`、`server-defaults`、`tool` 内、`when` 直下）に `mcp` ブロックを置くと、黙って無視されるのではなく読み込みエラーになります。v2 の `tool` 記述は閉じた構文で、未知のプロパティ・未知の子ノードは v1 と違って受理されません。移行例は[移行ガイド](archive/migration.ja.md#kdl-スキーマ-v2-への移行)を参照してください。

MRTR（2026-07-28）の `input_required` 中間応答が運ぶ `inputRequests` の各追加要求（`elicitation/create`、`sampling/createMessage`、`roots/list`）もこの規則で制御します。追加要求が通るのは、元要求が許可済みの `tools/call` / `resources/read` / `prompts/get` で、元要求の `_meta.clientCapabilities` がその capability（`elicitation` / `sampling` / `roots`）を宣言し、かつここに `allow` 規則がある場合だけです。一つでも不許可の要素があれば応答全体を拒否し、クライアントには JSON-RPC エラーを返します。`requestState` は不透明値として内容を一切検査せず、権限判定にも使いません。

### Confused Deputy の役割とパス抽出規則（スキーマ v2）

`confused_deputy_protection`（デフォルトはオフ）はツール名ではなく、ツールに明示した役割で動きます。`tool` 直下の `deputy` ブロックが役割と、その駆動に使うパス抽出規則を結び付けます。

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

- `role="discover"`: その呼び出しに相関した**正常終了**応答だけが `known_paths` を育てます（子プロセス 1 つにつき 1 つのプロセス局所集合 — セッションでも `requestState` でもありません）。JSON-RPC エラー、`isError` 応答、`input_required` 中間応答は一切登録しません。ポインタ規則は `/result/` で始める必要があります。記録値は利用側と同じ正規化を通ります（`file:` URI はファイルシステムパスになり、パーセントエスケープはデコード、NFKC）— `roots[].uri` のような URI 型フィールドも、素のパスで呼ぶ利用呼び出しと一致します。
- `role="use"`: 規則が要求から抽出したパスはすべて `known_paths` 済みでなければなりません。ポインタは `/params/` で始めます。抽出失敗、切り詰められた一致集合（256 値超過）、解決可能な対象の欠如はすべて拒否します — 利用呼び出しが検査なしで通ることはありません。設定した規則とは無関係に、`params.inputResponses` 内のパスと判定される値は常に検査対象に含まれます。
- `role="none"`: そのツール名への互換マッピングを外します。規則は宣言できません。

`extract` は制限付き JSON Pointer です — メンバー名、`*` ワイルドカード、10 進インデックス、`~0`/`~1` エスケープ、任意で `split="lines"`。`shape` は組み込み構造名です: `fs_targets` は周知のパス引数キーとパスと判定される値を読みます（利用側で唯一の shape）、`mcp_list_result` は `result.content[].text` の行、`content[].resource.uri`、`resources[].uri`、`roots[].uri`、`files[].path` を読みます（発見側で唯一の shape）。どちらもコードや任意の評価式は表現できません。上限は固定です: ブロックあたり 16 規則、ポインタは 256 バイト / 16 セグメント、ポインタごとの解決値は 256 個まで。

`deputy` ブロックの無いツールには固定名の結び付きが残ります: `list_files` / `list_directory` は `shape "mcp_list_result"` を持つ `role="discover"`、`read_file` は `shape "fs_targets"` を持つ `role="use"` として振る舞います。明示した `deputy` ブロックはマッピングに常に優先します — マッピングを解除する `role="none"` を含みます。明示した `deputy role="use"` ブロックを持つツールはセキュリティ契約を持つものとみなされ（互換マッピングの `read_file` は含みません）、`auto` デフォルトでは明示的な `allow` / `inspect` が無ければ `inputResponses` を拒否します。

配置は厳格です: `deputy` は `policy version=1` 下、`confused_deputy_protection #true` 無し、`tool` 直下以外に置くと読み込みエラーになります（v2 の閉じた tool 構文により、変更前の v2 バイナリも未知ノードとして拒否します）。ブロックは他のツール設定と同様に `extends`、`include`、一致した `when` 経由でマージされます — 子ポリシーのブロックは親のものをまるごと置き換えます。`profile` は `deputy` を保持できません（同じ配置規則で拒否されます）。プロファイルを参照するツールは、ツール自身に書いた `deputy` ブロックをそのまま保持します。

## 6. 通常起動で再確認し、差分を pin し直す

クライアントの起動設定から `--dry-run` を外し、監査ログを `enforced.jsonl` など別名にして再起動します。設定変更は guard の再起動後に反映されます。
[手順 3](#verification) の表をもう一度試し、許可した操作の実行結果と、拒否した操作の JSON-RPC エラー・`action="denied"` を確認します。

RPC 検査を通過しても OS が起動やアクセスを拒否する場合があります。サーバーの標準エラーと監査ログを併せて確認してください。OS での拒否がすべて JSONL に記録されるわけではありません。
`MCP_WRIT_SKIP_SANDBOX` や `sandbox allow_degraded=#true` を回避策として有効にした状態を、通常の保護の検証結果にはしないでください。

ポリシーを変更したら guard を再起動し、成功ケースと拒否ケースの両方を再確認します。
サーバーを更新した場合は草案を別ファイルへ再生成し、ツール・スキーマ・ハッシュ・必要権限の差分を確認してから採用します — その差分の確認をもって `tools-list-hash` と起動対象ハッシュ（`binary-hash` / `entrypoint-hash`）を pin し直します。ピンを消すだけで不一致を解消する手順にはしません。`binary-hash` / `entrypoint-hash` / `tools-list-hash` の不一致は、このホストのファイルまたは広告ツール集合がレビュー時のものではなくなったことを意味します。

継承やファイル分割など、追加の構文は [policy.example.kdl](../policy.example.kdl) と[ポリシーリファレンス](guide.ja.md#5-ポリシーリファレンス)を参照してください。
