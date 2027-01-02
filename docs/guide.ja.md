# MCP Writ ユーザーガイド

まず[クイックスタート](../README.ja.md#クイックスタート)を参照してください。[コマンド](#4-サブコマンド)、[ポリシー](#5-ポリシーリファレンス)、[コンテナ](#6-コンテナラッピング詳解)、[トラブルシューティング](#7-faq--トラブルシューティング)から各説明に進めます。

編集例と検証を含む一連の手順は[ポリシー作成ガイド](policy-authoring.ja.md)を参照してください。

MCP Writ は、[Model Context Protocol (MCP)](https://modelcontextprotocol.io/) サーバー向けの Rust 製セキュリティランナーである。既存の MCP サーバーを**変更なしに**ラップし、ポリシーベースのアクセス制御、OS レベルのサンドボックス、監査ログを適用する。

---

## 1. 設計思想

MCP Writ は関心の分離の原則に基づく**4コンポーネントアーキテクチャ**を採用している。各コンポーネントがセキュリティの一側面を担当し、それらが組み合わさって多層防御を形成する。

### コンポーネントの役割

| コンポーネント | 役割 | 主要技術 |
|-----------|---------------|-----------------|
| **Inspector** | **ネイティブ** ELF / Mach-O の静的解析。システムコール、インポートされたシンボル、抽出された文字列（URL、パス、環境変数）、リスクスコアを含む能力プロファイルを生成する。解釈系（`python` / `node` / `npx`）ではバイナリを能力の正と**しない**。Legislator がソース / AST 経路を使う。 | goblin（ELF/Mach-O パーサー）、iced-x86 + yaxpeax-arm（逆アセンブラ）、バックワードスライシング。解釈系はソース / AST |
| **Legislator** | `2026-07-28` と `2025-11-25` に明示対応する MCP クライアント。使い捨ての兄弟プロセスで `server/discover` をプローブし、`2026-07-28` の `_meta` または `2025-11-25` の `initialize` ハンドシェイクで `tools/list` を取得する。ヒューリスティクスで意図プロファイルを推定し、ネイティブバイナリまたは解釈系 AST の能力と交差検証してポリシー草案を作成する。任意の `--self-test` は Warden 付きで証拠を集める（ドラフト補助。自動適用ではない）。 | stdio で両バージョンに同時対応（`2026-07-28` `_meta` + `2025-11-25` `initialize`）、未実装版の明示的拒否、ヒューリスティクス、交差検証、Warden 付き自己検証 |
| **Warden** | MCP サーバープロセスの起動前に OS レベルのサンドボックスを適用する。ファイルシステムアクセス、システムコール（Linux）、プロセス／ネットワーク能力（プラットフォーム依存）を制限し、ポリシーで許可された操作のみをサーバーに許可する。 | Linux: Landlock + seccomp + `no_new_privs`。Windows: AppContainer、Job Object、DACL 付与。macOS: `sandbox-exec` SBPL |
| **Auditor** | MCP クライアントとサーバー間の JSON-RPC プロキシとして動作する。すべての `tools/call` をポリシー（`side_effect`、秘密パス照合、任意の軌跡）と照合し、初見の `tools/list` マニフェスト（CC-001〜015）をスキャンし、`list_changed` を再検証し、オプトインの混乱した代理人検査向けにプロセス局所のセッション状態を追跡し、監査ログを出力する。 | nojson（serde 不使用の JSON パーサー）、セッション状態マシン |

### アーキテクチャ図

```mermaid
graph TB
    subgraph "解析と任意のツール検出"
        I[Inspector<br/>バイナリ静的解析] -->|能力プロファイル| L[Legislator<br/>ポリシー草案生成]
        T["MCP サーバー<br/>(tools/list)"] -->|意図プロファイル| L
        L -->|ポリシー草案<br/>policy.kdl| P[(ポリシーファイル)]
    end

    subgraph "ランタイム実行"
        P --> W[Warden<br/>OS サンドボックス]
        P --> A[Auditor<br/>JSON-RPC プロキシ]
        W -->|Landlock + seccomp| S[MCP サーバープロセス]
        C[MCP クライアント<br/>stdin] --> A
        A -->|許可されたリクエスト| S
        S -->|レスポンス| A
        A -->|出力| O[MCP クライアント<br/>stdout]
    end

    style I fill:#e3f2fd
    style L fill:#e8f5e9
    style W fill:#fff3e0
    style A fill:#fce4ec
```

---

## 2. セキュリティモデル

MCP Writ は**多層防御**を実装している。複数の独立したセキュリティレイヤーにより、あるレイヤーが突破されても他のレイヤーが引き続き防御を提供する。

### 防御レイヤー

```mermaid
graph LR
    subgraph "レイヤー 1: OS サンドボックス"
        W1["no_new_privs<br/>(権限昇格の防止)"]
        W2["Landlock<br/>(ファイルシステム制限)"]
        W3["seccomp<br/>(システムコールフィルタ)"]
    end

    subgraph "レイヤー 2: JSON-RPC 検査"
        A1["ポリシーチェッカー<br/>(ツールの許可/拒否)"]
        A2["スキーマ検証<br/>(引数制約)"]
    end

    subgraph "レイヤー 3: セッション追跡（オプトイン）"
        S1["混乱した代理人<br/>（deputy ロール + 抽出規則）"]
    end

    W1 --> W2 --> W3 --> A1 --> A2 --> S1
```

### 攻撃シナリオと対策

| 攻撃ベクトル | 防御レイヤー | メカニズム |
|--------------|-------------|-----------|
| 不正なファイルシステムアクセス | Warden (Landlock) | ファイルシステムパスがポリシーで定義された `read_only` / `read_write` リストに制限される |
| 未許可のシステムコール（ptrace, socket） | Warden (seccomp) | 明示的に許可されたシステムコールのみ通過し、それ以外は `EPERM` を返す |
| 不正なツール呼び出し | Auditor（チェッカー） | 未知または拒否されたツールへの `tools/call` リクエストは、通常実行では JSON-RPC エラーでブロックされ、dry-run では監査のために違反として転送される。それらのツールは `tools/list` 応答からも隠される |
| 引数内の機密データ | Auditor（スキーマ検証） | `args_schema` がツール引数を JSON Schema に基づいて検証する |
| 権限昇格 | Warden (`no_new_privs`) | サンドボックス適用前に設定され、setuid/setgid による新しい権限の取得を防止する |
| 混乱した代理人攻撃 | Auditor（`confused_deputy_protection`、オプトイン） | **デフォルトはオフ**。発見役割ツールの正常終了応答がプロセス単位の `known_paths` を育て、集合に無いパスへの利用役割呼び出しを拒否する。役割はツールごとの `deputy` ブロックで指定（スキーマ v2）。ブロックが無ければ `list_files` / `list_directory` が発見、`read_file` が利用。役割の結び付かないツール名にはこの機能の検査はかからない（通常のポリシー検査はそのまま適用）。同一子プロセスを共有するクライアントは集合を共有する |
| 隠し命令 / ホモグリフ / fs+net スキーマ（CC-001〜015） | Verifier（初見 `tools/list` スキャンと `list_changed` 再検証） | Critical / High はセッション abort（CC-005 / CC-007 / CC-011 / CC-012 を含む）。Medium は警告 / 監査のみ。説明文は剪定・書き換えしない。scan+hash 後の 検証後の転送処理 は hash v4 / スキャン対象フィールドだけを再構築して転送する（未知の vendor キーは落とす） |
| allow glob 内の予約済み秘密パス | Auditor（secret-overlay） | デフォルトオン。allow glob は予約集合を上書きできない。検査後の TOCTOU は Warden の責務 |
| `read_only` ツールへの URL / ホスト引数 | Auditor（`side_effect`） | 読込時の整合検査に加え、実行時に拒否 |
| ツールをまたぐ read 後の持ち出し | Auditor（オプトイン `trajectory`） | 成功した `read_only` のあと、次の別ツールが network 系、または引数に host / URL を含む場合に拒否。同一ツールでも非 network 呼び出しが host/URL を持ち込めば拒否。`result.isError` は成功ではない。デフォルトオフ。有効時は許可ツールすべてに `side_effect` が必要 |

Landlock / seccomp / `no_new_privs` の行は Linux 向けである。Windows は AppContainer、Job Object、ACL 付与を使う。詳細は [プラットフォーム注記（Windows）](#プラットフォーム注記windows) を参照。

### 多層防御シナリオ

次の図は、MCP Writ の多層防御が不正なリクエストおよび侵害されたサーバープロセスの振る舞いをどのように制約するかを示している。各レイヤーが独立して機能し、一方のレイヤーを迂回しても別のレイヤーが制約を維持する。

```mermaid
sequenceDiagram
    participant CLI as クライアント (または攻撃的プロンプト)
    participant AUD as Auditor (JSON-RPC プロキシ)
    participant SRV as MCP サーバープロセス
    participant SEC as seccomp (syscall フィルタ)
    participant LL as Landlock (ファイルシステム)
    participant NNP as no_new_privs

    Note over CLI,AUD: 【レイヤー1: RPC 検査 (C2S 方向)】
    CLI->>AUD: tools/call "exec_shell"
    AUD-->>CLI: エラー -32001 (ツール拒否)

    CLI->>AUD: tools/call "read_file" {path: "/etc/passwd"}
    AUD-->>CLI: エラー -32001 (パス拒否)

    Note over SRV: 【レイヤー2: OS サンドボックス (サーバー侵害時)】
    Note over SRV: サーバー内部で悪意あるコードが実行された場合
    SRV->>SEC: syscall: ptrace(PTRACE_ATTACH, ...)
    SEC-->>SRV: EPERM（システムコール不許可）

    SRV->>SEC: syscall: connect(C2サーバー)
    SEC-->>SRV: EPERM（ネットワーク/socket 不許可）

    SRV->>LL: open("/etc/shadow")
    LL-->>SRV: EACCES（Landlock パス外拒否）

    SRV->>NNP: setuid バイナリの実行
    NNP-->>SRV: 権限昇格拒否（no_new_privs 有効）
```

**重要なポイント:**

- **Auditor** はクライアントからサーバーへの JSON-RPC `tools/call` リクエストをリアルタイムに検査し、未許可のツールや範囲外引数をサーバー到達前にブロックする。
- **Warden（seccomp + Landlock + no_new_privs）** はサーバープロセスに OS レベルのサンドボックスを適用する。Linux の通常起動には `execve` の明示許可が必要で（起動エントリポイントが発行するのは `execve` であり、別システムコールの `execveat` では肩代わりできない）、その許可は子プロセスにも残る。サンプルポリシーにはこの起動用権限を含めている。`exec_shell` の拒否は RPC 検査であり、それだけでは直接の `execve` を止めない。
- ファイルシステムの制限は、プロセスレベルの Landlock（加算型アクセス制御）と RPC レベルの引数検査（きめ細かな拒否ルール）が組み合わさって提供される。
- **Landlock** はファイルシステムアクセスをポリシーで定義されたパスのみに制限する。
- **`no_new_privs`** は setuid バイナリによる権限昇格を防止する。
- アプリケーション層（Auditor の `side_effect` / secret-overlay / 初見 `tools/list` / 任意の軌跡 / オプトインの混乱した代理人検査）と OS 層（Warden）の両方で不正操作を防ぐ。

### フェイルセキュアの原則

MCP Writ は**デフォルト拒否**のアプローチを採用している:

- ポリシーに記載されていないツールはブロックされる（デフォルトで許可されない）。
- `tools/list` 応答は通常実行ではポリシーで許可されたツールのみを返す。拒否・未記載のツールは検証済み応答から除外される（検証ハッシュは引き続き全件の advertised セットを対象とする）。`--dry-run` ではフィルタせず全件を転送し、フィルタした場合の仮定の結果を `tools_list.filtered` 監査イベントとして記録する。
- 許可リストにないシステムコールはブロックされる。
- `defaults.network` の `allow` に含まれない宛先は、`deny host="*"` があるとき Auditor がブロックする。**Windows** の既定 `appcontainer` 機構では同じ組み合わせ（`allow host="…"` と `deny host="*"`）は **ポリシー読み込み時に拒否** される。AppContainer は宛先を固定できないため、OS 層は deny-all（allow リスト空）か無制限（`allow host="*"` / `deny_all_others=false`）のみ。`--windows-mechanism psec` では素の IPv4 宛先に限りこの組み合わせが表現可能（他の形式は引き続き拒否）。宛先単位の検査はどのプラットフォームでも `tool.network`（Auditor）に残る。
- 不正な JSON やパース不能なリクエストは拒否される。

このモデルが閉じないもの — RPC 検査と利用の隙間、起動 pin の残存、egress 経路の残存リスク — は [§8 構造的限界と残存リスク](#8-構造的限界と残存リスク) に仕様として開示する。

---

## 3. デプロイメントシナリオ

MCP Writ は MCP エコシステムにおけるさまざまなデプロイメントパターンに対応している。以下の図は、一般的な構成における MCP Writ の位置づけを示している。

### ローカル MCP サーバー（`run` コマンド）

最も一般的な構成: MCP クライアント（Claude Desktop、VS Code、Cursor など）が `mcp-writ run` を通じてローカル MCP サーバーを起動する。ガードプロセスがサーバーをラップし、サンドボックスとプロキシレイヤーを透過的に適用する。

```mermaid
graph TD
    subgraph "開発マシン"
        CLIENT["MCP クライアント<br/>(Claude Desktop / VS Code / Cursor)"]
        subgraph "mcp-writ プロセス"
            AUDITOR["Auditor<br/>JSON-RPC プロキシ"]
            WARDEN["Warden<br/>サンドボックス設定"]
        end
        subgraph "サンドボックス化された子プロセス"
            SERVER["MCP サーバー<br/>(node / python / バイナリ)"]
        end
        CLIENT -->|stdin| AUDITOR
        AUDITOR -->|"ポリシーチェック済み<br/>リクエスト"| SERVER
        SERVER -->|stdout| AUDITOR
        AUDITOR -->|"レスポンス"| CLIENT
        WARDEN -.->|"Landlock + seccomp<br/>起動前に適用"| SERVER
    end
    SERVER -.->|"制限されたアクセス"| FS[("ファイルシステム<br/>/workspace のみ")]
    SERVER -.->|"フィルタされたシステムコール"| KERNEL[("OS カーネル<br/>許可されたシステムコールのみ")]

    style AUDITOR fill:#fce4ec
    style WARDEN fill:#fff3e0
    style SERVER fill:#e3f2fd
```

**重要なポイント:**
- MCP クライアントはサーバーを直接起動する代わりに `mcp-writ run` を起動する
- Warden はサーバープロセスの生成**前に** Landlock + seccomp を適用する
- Auditor はクライアントから送信される `tools/call` をポリシーと照合する。サーバー応答は `tools/list`（スキャン + ハッシュの後に 検証後の転送処理）と `notifications/tools/list_changed`（再検証が終わるまで保持）を除きパススルーする
- ページネーション結合後の初見 `tools/list` でマニフェストスキャン（CC-001〜015）が走る。Critical / High はセッション abort、Medium は監査 / 警告のみ。詳細は [ツール制御と制約](#ツール制御と制約)

### コンテナ化された MCP サーバー（`wrap-image` + `run-image`）

コンテナイメージとして配布される MCP サーバーに対し、`mcp-writ wrap-image` が `mcp-secure-runner` を注入し、`run-image` がセキュア化されたコンテナを起動する。

```mermaid
graph TD
    subgraph "ホストマシン"
        CLIENT2["MCP クライアント"]
        GUARD2["mcp-writ run-image"]
        subgraph "Docker / Podman コンテナ"
            RUNNER["mcp-secure-runner<br/>(PID 1)"]
            AUDIT2["Auditor<br/>JSON-RPC プロキシ"]
            WARD2["Warden<br/>サンドボックス"]
            SRV2["オリジナル MCP サーバー"]
            RUNNER --> WARD2
            WARD2 -.->|"Landlock + seccomp"| SRV2
            RUNNER --> AUDIT2
            AUDIT2 -->|"プロキシ I/O"| SRV2
        end
        CLIENT2 -->|stdin| GUARD2
        GUARD2 -->|"docker run -i"| RUNNER
    end
    POLICY[("policy.kdl<br/>(ホスト)")] -.->|"-v :ro マウント"| RUNNER
    LOGS[("log-dir または監査証拠<br/>(ホスト)")] -.->|"-v マウント"| RUNNER

    style RUNNER fill:#e8f5e9
    style AUDIT2 fill:#fce4ec
    style WARD2 fill:#fff3e0
```

**重要なポイント:**
- ホスト側の `mcp-writ` はコンテナのライフサイクルと I/O リレーのみを担当する
- コンテナ内では `mcp-secure-runner`（PID 1）がすべてのセキュリティレイヤーを適用する
- ポリシーファイルはホストから読み取り専用でマウントされ、コンテナ側から変更できない
- `--log-dir` は監査証跡の永続化のためにオプションでマウントされる。無い場合でも `run-image --report` は起動専用の監査証拠をマウントする

### マルチサーバー環境

複数の MCP サーバーを使う場合は、サーバーごとに `mcp-writ` インスタンスと個別のポリシーを割り当てる。分離の範囲は各ポリシーのパスや権限に依存し、共有する書き込み可能な領域などを通じて他のサーバーへ影響する可能性は残る。

```mermaid
graph LR
    CLIENT3["MCP クライアント<br/>(Claude Desktop)"]

    CLIENT3 --> G1["mcp-writ<br/>policy-fs.kdl"]
    CLIENT3 --> G2["mcp-writ<br/>policy-git.kdl"]
    CLIENT3 --> G3["mcp-writ<br/>policy-db.kdl"]

    G1 --> S1["filesystem-server<br/>(ファイル読み書き)"]
    G2 --> S2["git-server<br/>(リポジトリ操作)"]
    G3 --> S3["database-server<br/>(SQL クエリ)"]

    S1 -.-> FS1[("/workspace")]
    S2 -.-> FS2[("/repos")]
    S3 -.-> DB[("PostgreSQL")]

    style G1 fill:#e8f5e9
    style G2 fill:#e8f5e9
    style G3 fill:#e8f5e9
```

**重要なポイント:**
- 各 MCP サーバーには専用の `mcp-writ` インスタンスと個別のポリシーが割り当てられる
- ポリシーが独立するのは設定されたパスと権限の範囲に限られる: この例のように重複しない許可を設定した場合、ファイルシステムサーバーは git リポジトリにアクセスできず、git サーバーは SQL を実行できない
- サーバー間で共有する書き込み可能なパス、認証情報、ネットワーク権限を確認する

### リモート MCP ゲートウェイとの直列構成

MCP トラフィックの前段にリモートゲートウェイ製品 — 認証・集中管理・応答検査 — を置く運用でも、mcp-writ はサーバーと同じホスト上の同じ経路に残せる:

```mermaid
graph LR
    RC["リモート MCP クライアント"] -->|"HTTPS / SSE"| GW["リモート MCP ゲートウェイ"]
    GW -->|"ローカル stdio 起動"| MW["mcp-writ run<br/>Auditor + Warden"]
    MW --> SRV["ローカル MCP サーバー"]
```

**重要なポイント:**
- ゲートウェイのローカルサーバー連携に `mcp-writ run --policy … --audit-log … -- <command>` を stdio の上流コマンドとして起動させる — サーバーごとに 1 つのガードと専用ポリシーで、上のマルチサーバー構成と同じ形。mcp-writ が話すのは stdio のみで、リモート側のトランスポートはゲートウェイ側で終端し、ガードには届かない
- **ゲートウェイの役割:** リモートトランスポートの終端、クライアントの認証・認可、カタログ／ポリシーの集中配布、応答検査と DLP、フリート横断のテレメトリ
- **mcp-writ の役割:** サーバーのすぐ隣でのホスト単位の強制 — 起動した子プロセスへの OS サンドボックス、`tools/list` 検証、ツール単位許可リストと引数検査、secret overlay、サーバーと同じホストに書かれるセッション監査ログ
- **境界:** ゲートウェイが見るのは RPC ペイロードでサーバープロセスではなく、mcp-writ が見るのは転送された JSON-RPC ストリームでリモート主体ではない — 主体ごとの可否はゲートウェイ、プロセス単位の封じ込めは mcp-writ の担当。互いに代替は効かない: ツール呼び出しをフィルタするゲートウェイは子プロセスをサンドボックス化できず、ガードはリモートの呼び出し元を認証できない
- **クライアントごとの分離:** `mcp-writ run` 1 つは 1 本の stdio セッションと 1 つの子プロセスを包むため、ゲートウェイが複数のリモートクライアントをそのセッションへ多重化すると子プロセスのプロセスローカルな状態を全クライアントで共有する — `confused_deputy_protection` の `known_paths` 集合と trajectory 検査の直近 side_effect はプロセス単位で、クライアント単位ではない。どちらかをクライアントごとにする必要があるときは、多重化せずクライアントごとにガード＋子プロセスを別に起動する

### 実行方式と対応状況

`run` はホスト上のコマンド、`run-image` はラップ済みイメージを起動し、`plan` はいずれの起動も実行せずに診断する。各行はホスト・ワークロード対象・方式とその分類を示す。「検証環境」は証拠を採った構成であり、主張の範囲を限定するものであって、一般的な対応宣言ではない。この表はどの実行方式が存在するかを示すものであり、ポリシー領域ごとの OS 差は [OS 別の適用範囲](#os-別の適用範囲)を参照する。

| ホスト | ワークロード | 方式 | 対応操作 | 状態 | 検証環境 |
|---|---|---|---|---|---|
| Linux x86-64・AArch64 | ホストコマンド | ネイティブ Warden（Landlock + seccomp + `no_new_privs`）— `--linux-mechanism native`、または `auto` が namespaced 利用不可・要求未充足かつ native が要求を満たす場合 | `run`、`plan` | **採用** | `ubuntu-latest`・`ubuntu-24.04-arm` の CI と実機。Landlock ABI V1 までのカーネル（WSL2 5.15 など）は `sandbox allow_degraded=#true` 指定時のみ部分適用で起動 |
| Linux x86-64 | ホストコマンド | namespaced Warden（userns + netns + mountns + pidns、TUN 供給 TCP/UDP プロキシ + 内蔵 DNS ゲート）— `--linux-mechanism namespaced`、`auto` が優先 | `run`、`plan` | **採用・条件付き** — 起動ごとに capability probe（userns/netns/mountns/pidns・uid/gid マップ・/proc 再マウント・TUN・loopback・経路）を実施。非対応ホストや充足不能なポリシーは拒否し、native へは決してフォールバックしない | WSL2 Ubuntu 24.04 x86-64、kernel 6.18.40.1 — 選択表・TCP/UDP/DNS の実機記録は [linux-namespaced-proxy.md](validation/linux-namespaced-proxy.md) |
| macOS arm64 | ホストコマンド | ネイティブ Warden（`sandbox-exec` SBPL） | `run`、`plan` | **採用** — 旧式機構。[プラットフォーム注記（macOS）](#プラットフォーム注記macos)を参照 | `macos-latest` CI。macOS 26.6.2 arm64 実機 |
| macOS x86-64 | ホストコマンド | ネイティブ Warden（`sandbox-exec` SBPL） | `run`、`plan` | ビルドあり。サンドボックス適用は**未検証** | リリースアーカイブの対象として存在。x86-64 macOS の試験レグはなし |
| Windows x86-64 | ホストコマンド | ネイティブ Warden（AppContainer + Job + DACL）— `--windows-mechanism appcontainer`（既定） | `run`、`plan` | **採用** | `windows-latest` CI。Windows 11 25H2（26200.9457）実機 |
| Windows x86-64 | ホストコマンド | ネイティブ Warden — `psec`（ProcessSecurityEnvironment v1.0 + Job。明示的な `--windows-mechanism psec`） | `run`、`plan` | **採用・条件付き** — 起動ごとに capability probe を実施。非対応ホストや表現不能なポリシーは拒否し、AppContainer へは決してフォールバックしない。ワイヤ契約は preview 文書段階。[Windows 隔離評価](validation/windows-isolation.md) 参照 | Windows 11 Pro 25H2（26200.9457）x86-64 実機。probe + 実機起動 + 拒否レグは [PR-31 記録](validation/windows-isolation.md#pr-31-product-integration--psec) |
| Windows arm64 | ホストコマンド | ネイティブ Warden | `run`、`plan` | ビルドあり。サンドボックス適用は**未検証** | リリースアーカイブの対象として存在。arm64 Windows の試験レグはなし |
| Linux・macOS・Windows | Linux OCI イメージ | `container`（既定の隔離）— `docker` または `podman` エンジン（`buildah` はイメージビルド専用） | `wrap-image`、`containerize`、`run-image`、`plan --image` | **採用** | Container tests ワークフロー（ubuntu-22.04 + Docker デーモン）。`podman` は受理されるエンジンだが記録された検証レグは無い |
| Linux | Linux OCI イメージ | `kata` — 専用 Kata VM。docker エンジンのみ | `run-image`、`plan --image` | **採用・条件付き** — dockerd 登録の `kata` runtime と `/dev/kvm`・`/dev/vhost-vsock` が必要 | docker 29.1.3 + Kata 4.2.0 + QEMU、WSL2 Ubuntu 24.04 x86-64 — [Kata 検証](validation/kata.md) |
| macOS 26+ arm64 | linux/arm64 イメージ | `apple-container` — Apple の `container` ツール | `run-image`、`plan --image`。イメージビルドは別途 `container build` | **採用・条件付き** — `container system` が稼働していること | macOS 26.6.2 arm64、`container` 1.5.0 — [Apple container 検証](validation/apple-container.md) |
| Windows x86-64 | windows/amd64 イメージ | `hyperv` — Windows コンテナモードの docker エンジン | `wrap-image`、`run-image`、`plan --image` | **採用・条件付き** — `OSType=windows` と `vmcompute`/`hns` サービスが必要。イメージの記録 OS ビルドがホストを超えないこと | Windows 11 25H2（26200.9457）、docker 29.7.2、Server Core ltsc2025 — [Hyper-V 検証](validation/windows-hyperv.md) |
| Windows x86-64 | コマンドペイロードディレクトリ | `windows-sandbox` — リレー経由の Store `wsb` CLI | `run`、`plan`（`run-image` では使えない） | **採用・条件付き** — 対話セッション・単一の使い捨て VM・信頼するホストと Default Switch | Windows 11 25H2（26200.9457）、Store Sandbox 0.8.107.0 — [Windows Sandbox バックエンド](validation/windows-sandbox-product.md) |
| Windows x86-64 | linux/amd64 イメージ | `container`（既定の隔離）— `wslc` エンジン、ユーザーごとの共有セッション VM 内の WSL Containers ユニット | `wrap-image`、`containerize`、`run-image`、`plan --image` | **採用・条件付き** — 明示的な `--engine wslc` のみ（自動検出では選ばれず、docker/podman の暗黙の代替にもならない）。WSL ≥ 2.9.3 と `wslc` の解決（`C:\Program Files\WSL\wslc.exe` または `MCP_WRIT_WSLC_EXE` — 隔離ドライバーに PATH は使われない）。セッション VM は substrate の配管であり隔離境界ではない — 起動は `unit=container` と記録し `vm` とは記録しない | Windows 11 25H2（26200.9457）、WSL 3.0.1.0／`wslc` クライアント 3.0.1.0、カーネル 6.18.40.1-1 — [WSL Containers 検証](validation/wslc.md) |

候補および拒否される組み合わせ:

| 組み合わせ | 状態 | 備考 |
|---|---|---|
| Windows ホスト、Win32 app isolation / IsolationSession | **候補 — 未実装** | preview または Insider 段階の機構で、方式別に評価中。リリース契約は存在しない。PSEC はこの行を離れ、上表の opt-in `--windows-mechanism psec` として実装済み |
| `podman` エンジン + `kata` 隔離 | **非対応** | Kata バックエンドは docker エンジンのみ。他エンジンは推測で対応せず拒否される |
| 実行エンジンとしての `buildah` | **非対応** | `buildah` はイメージをビルドする（`wrap-image`、`containerize`）。実行はできない |
| Windows arm64 ゲストイメージ | **契約対象外** | Windows arm64 用のランナー成果物が存在しない |
| Windows x86-64 以外での `hyperv` / `windows-sandbox`、Apple Silicon 以外の macOS での `apple-container`、Linux 以外での `kata` | **非対応** | 各バックエンドがホスト条件を宣言しており、不一致は選択時または `plan` 時に拒否される。黙ってフォールバックしない |
| Windows 以外のホスト、WSL が下限 2.9.3 未満、または `wslc` が解決不能な環境での `--engine wslc` | **拒否** | `plan` は `engine.resolve` が fail で不足の前提（`wsl.product`/`wslc.cli` チェック）を指名する。docker/podman への暗黙の代替は選択されない |
| capability probe が失敗するホスト、または spec が表現できないポリシーでの `--windows-mechanism psec` | **拒否** | probe または `policy-check` ステージが起動/ポリシー読み込みを拒否する — AppContainer へのフォールバックは決して行わない |

拒否された方式には必ず理由が示される — `run-image` は選択を拒否し、`plan` は通常コンテナとして計画する代わりに、不足している前提を指名する `blocked` 結果を返す。

**位置づけ。** ネイティブ Warden は設計上 **Linux 第一** である: Landlock + seccomp + `no_new_privs` は、本プロジェクトが保証を最も完全に観測・検証できる機構だ。他 OS のネイティブ機構はプラットフォームが提供するものに限られる — macOS では旧式の `sandbox-exec`、Windows では全有・全否の capability（または条件付き PSEC）— であり、ワークロードがその機構以上に強い境界を必要とする場合、設計上の答えは隔離経路（`--isolation kata|apple-container|hyperv|windows-sandbox`、または `--engine docker|podman|wslc` の OCI コンテナ）であって、暗黙の代替は行わない。

**ドライバー／ヘルパー解決。** 隔離境界を準備・立証する実行体はすべて、サブプロセス起動前に一度だけ信頼できる絶対パスへ解決される。`docker`/`podman`/`buildah`/Apple の `container` は PATH を一度だけ引く — ただし**管理者プロビナンス**の下で: 解決後パスの全構成要素が管理者プリンシパルのみによって置換可能であること（Unix では root 所有かつグループ・他人いずれも書込み不可 — グループ所属だけでは管理者プロビナンスを証明できないため、`root:staff` 系の慣例も信頼せず拒否する、Windows では SYSTEM/Administrators/TrustedInstaller 所有かつ信頼されない受託者へ書き込み・削除・ACL 制御を与えない DACL — 名前付きの非管理者トラスティも対象）。呼び出し側自身が書き換えられるヒット — 単に呼び出し側が所有しているものも含む — はドライバーとして採用せず拒否し、同名の後続 PATH エントリへのフォールスルーも行わない（影武者こそが攻撃であり、ミスではない）。これは PATH 慣習からの意図的な変更であり、呼び出し側所有のプレフィックスに入ったエンジン（Homebrew、`~/.local/bin`、cargo/pipx の shim、`~/.docker` 下の実体へ向く Docker Desktop の `docker` リンクなど）は既定では隔離ドライバーとして使えない。解決はスペルではなく検証済みの*オブジェクト*を束縛する: 正規パスはファイル同一性（dev+ino / ボリューム+ファイルインデックス）とサイズ・mtime でピン留めされ — Unix ではさらに inode 変更時刻も加える（ユーザ空間呼び出しでは戻せないため、サイズと mtime を保全する書き換えも捕捉する）—、Windows では share-read 限定のハンドルを束縛の存続期間中保持する（束縛したドライバーファイルはランチャー稼働中は置換・削除できない — ドライバー更新はプロセス終了後に着地する）、spawn 直前に毎回その同一性が再検証される — 解決から probe・build・launch・監視・teardown の各段の間に差し替え・書き換えられたドライバーは fail-closed で止まり、解決済み名の下で代替バイナリは実行されない。Windows の OS ヘルパーも同じ方式で束縛され、システムディレクトリの綴りでのみ解決する — `wsl`/`wslc`/`wsb` は `%ProgramFiles%\WSL`・Store パッケージ配置・`System32`（`tasklist.exe`、`sc.exe`、`netsh.exe`、`powershell.exe`、`CheckNetIsolation.exe`）— PATH やカレントディレクトリは参照しない。ヘルパーの各 spawn もピン留めされたオブジェクトを事前に再検証するため、ワンショットヘルパーも長寿命ドライバーと同一の fail-closed 契約を持つ。呼び出し側が変更できる探索順で見つかった影武者バイナリは、サンドボックス構築前にランチャーのホスト権限で動いてしまうためである。`MCP_WRIT_*_EXE` fixture 上書きは既存ファイルの絶対パスを要求し、caller クラスの同じ置換ギャップ検査も通る必要がある（設定者は自分のファイルを既に制御できる）— 相対・不正な値はフォールスルーせず *absent* として扱う。開発環境ではドライバー単位の `MCP_WRIT_*_EXE` 上書きが推奨する回避策 — 綴ったバイナリだけを信頼し、他は何も緩めない。`MCP_WRIT_ALLOW_REPLACEABLE_DRIVERS=1` はより広い opt-out で、*すべての*ドライバー解決をテストリグやユーザー所有プレフィックスからエンジンを動かす環境向けに caller クラスへ格下げする — 本番起動で設定してはならない。この設定は本ハードニングが閉じた構築前置換をそのまま再開するためである。

**ドライバー配置（運用）。** 上記のプロビナンス規則は、エンジンのバイナリ自体が管理者だけが置換できる場所にあることを要求する。ホストごとの置き方:

- **Linux:** ディストリビューションのパッケージ管理でインストールし、`/usr/bin` — root 所有、グループ・他人とも書込み不可 — に置く。ディストリまたは上流の `apt`/`dnf` パッケージの `docker`、`podman`、`buildah` はこれを満たす。ユーザープレフィックスへの導入（`~/.local/bin`、cargo/pipx の shim、ホームディレクトリへの手動コピー、`root:staff` 系のグループ書込み可ディレクトリ）は満たさない
- **macOS:** Homebrew の `/opt/homebrew/bin` は導入ユーザーの所有になるため、そこに置いたエンジンは管理者プロビナンスを満たさず、フォールスルーではなく拒否される。管理者制御のルート下に入るパッケージで導入するか、ドライバーごとに正確なバイナリをピン留めする — `MCP_WRIT_DOCKER_EXE` / `MCP_WRIT_PODMAN_EXE` / `MCP_WRIT_BUILDAH_EXE` / `MCP_WRIT_CONTAINER_EXE` はそれぞれ絶対パスを 1 つ名指し、呼び出し側クラスで検証される — 解決後パスの全構成要素が呼び出し側または root の所有であることに加え、world-write はリーフでは常に拒否、祖先でも sticky ビットを持たない限り拒否される（`/tmp` のような sticky な world-write 祖先は許容）— ただし Unix ではグループ書込みの構成要素も「呼び出し側のグループは呼び出し側と権限を共有する」として受理されるため、同一グループの*別メンバー*がバイナリを置換し得る。解決はスペルを先に正規化して対象を検査する — グループに他ユーザーがいるときは、スペルどおりのオーバーライド側の連鎖と解決先の祖先の両方からグループ書込みを外しておくこと。無効・相対指定はそのドライバーに対してはエラーとなり、PATH へのフォールスルーにはならない — ただし自動検出ではそのエンジン候補が外れるだけなので、無効な `MCP_WRIT_DOCKER_EXE` があっても podman や buildah が選ばれ得る。Docker を必須とする場合は `--engine docker` を指定すること。`apple-container` ドライバーである Apple の `container` ツールも同じ規則に従う
- **Windows:** エンジンは `%ProgramFiles%`（Docker Desktop の既定導入先）または Administrators / SYSTEM / TrustedInstaller が制御するツリーに置く。OS ヘルパーはそもそも PATH を解決しない — `wsl`/`wslc`/`wsb` は `%ProgramFiles%\WSL`・Store パッケージ位置・System32 のみから来る — ため、WSL は Store/`winget` 経路で導入し、`wslc.exe` の手動コピーはしない。ヘルパーにもフィクスチャ上書き `MCP_WRIT_WSL_EXE` / `MCP_WRIT_WSLC_EXE` / `MCP_WRIT_WSB_EXE`（診断プローブ用の `MCP_WRIT_REG_EXE` / `MCP_WRIT_PWSH_EXE` を含む）があり、エンジンの上書きと同じ呼び出し側クラスの検証を受ける

2 つの opt-out は残す痕跡が異なる: `MCP_WRIT_ALLOW_REPLACEABLE_PATHS`（認可パス・ポリシー/`@file` ソース・entrypoint スクリプト・監査シンク・レポート出力先に対する置換可能祖先／信頼ソース検査の放棄、およびネイティブ／ホスト側 enforcement 経路におけるポリシーソースのファイルシステムプロビナンス判定の放棄 — ドライバーのプロビナンスは対象外）は記録に*残る* — 起動レポートに `allow_replaceable_paths` フィールド（`true` を書けるのはネイティブ `run` のレポートのみ — `run-image`／ゲストのレポートは、ホスト側の検査が変数を尊重していても無条件に `false` を書くため、そこでの `false` は opt-out 不使用の証明にならない）として、`server.connected` に `allow_replaceable_paths=true` トークンとして記録される（これもネイティブ `run` のみ — `run-image` の同レコードは opt-out 名を除去した後のゲストが発行するため、トークンが無くてもホスト側の検査が有効だった証明にはならない）。同じレコードの `policy_authority=digest|store|downgrade` トークンは、実際にポリシーを認可したブランチを示し、armed フラグだけでは区別できなかった空隙を埋める: `store` は operator 管理のファイルシステムプロビナンスが検証されたこと（downgrade が認可経路ではなかったこと）、`digest` は operator 承認の実効ハッシュが一致したことを示し、`downgrade` は armed された opt-out がプロビナンス検証の放棄に使われたことを意味する。`MCP_WRIT_ALLOW_REPLACEABLE_DRIVERS` に専用のレポート欄はなく、プロビナンスが拒否するはずの呼び出し側管理ドライバーが受理・解決されたこと自体だけが痕跡になる。`plan` の `engine.resolve` チェックが記録するのは受理したエンジンの*名前*だけで、ドライバーのパスやどの信頼クラスで検証されたかは証明できない — 起動環境と解決済みパスは個別に確認すること。どちらの opt-out も本番の起動では設定しない。

**Unix ネイティブ起動におけるポリシープロビナンス。** ファイル由来のポリシーは通常入力ではなく起動権限である。Unix のネイティブワークロードは通常ランチャーと同じ uid で実行されるため、mode 0644 ファイルの current-euid 所有は、その内容がオペレーター由来か、許可済みツリーへ書き込んだ以前のサンドボックス内ワークロード由来かを区別できない。サーバー選択へ bind した後、ネイティブ `run` とホスト側 Unix 適用ランチャー（`unotify-run`、`ebpf-run`、`namespaced-run`、`macos-proxy-run`）は、次の独立したプロビナンス根拠のどれかがある場合だけファイル由来ポリシーを受理する。

1. `MCP_WRIT_POLICY_APPROVAL_SHA256` が bind 済みポリシーのネイティブ起動用ダイジェスト（`sha256:<64 hex chars>`）と完全一致する。起動先のホストで、起動時と同じ `--server` 選択と `MCP_WRIT_ENV` を使って `mcp-writ policy resolve --format json` を実行する — ポリシーに相対ファイルシステムルールがある場合に限り、起動時と同じ作業ディレクトリから実行する（相対スペルは起動時に cwd オブジェクトへ解決されるため、その場合 cwd の同一性は認証対象の状態に含まれる。絶対パスのみのポリシーは cwd の状態を束縛せず、レビューと起動のディレクトリが違ってもダイジェストは変わらない）。レビュー済みの JSON スナップショットから `.policy.hash` を取り出し、ワークロードが書き込めるどのツリーにも置かないオペレーター設定へ保存する。ポリシーを変更するたびにレビュー用スナップショットを取り直す。effective hash は合成後のルート文書と、`extends`/`include`・`@file` スキーマ経由で取り込まれた内容を覆う。`policy resolve` は、出力ドキュメントが同じ強制契約へ往復復元できないダイジェストを出す代わりに `null` を返す。この変数はガードが消費し、ワークロードの spawn 前に除去される。
2. ダイジェストがない場合、ロードで取り込まれた全ファイルが root 所有であり、canonical / spelled 両方の置換チェーン上にある全ファイル・ディレクトリ・symlink 構成要素が root 制御下（root 所有、sticky ディレクトリの rename 規則を除き group/world writable でなく、macOS では非 root への extended-ACL write/control grant がない）にある。Linux と macOS では、葉または置換チェーン構成要素が FUSE 系ファイルシステム（macOS では macFUSE/osxfuse — カーネルが刻むファイルシステムタイプ名は常に `macfuse`/`osxfuse` プレフィックスを持つ。任意のタイプ名を宣言する FSKit 世代のユーザースペースファイルシステムはこの方法では区別できない）上にあるだけで拒否される — ユーザースペースサーバーが、この規則が信頼するはずの所有権・inode 同一性・バイト列を作れるためである。この否定判定は、あらゆるリモートファイルシステムをプロビナンス境界として認める意味ではない — ストレージの信頼が不確かなら digest 承認を使うこと。ワークロードが uid 0 であってはならない — その場合ワークロードは同じ root 身分を共有し、Unix の所有権では両者を区別できない。多くのネイティブランチャーはランチャーの uid を使うため、root ランチャーはこの条件を満たさない。`ebpf-run` は認可前に credential plan を解決し、ワークロードが非 root uid へ demote される場合だけこの根拠を使える。`--privileged-workload` では uid 0 のままなので拒否される。
3. `MCP_WRIT_ALLOW_REPLACEABLE_PATHS=1` が明示的な旧互換ダウングレードとして有効である。これは従来の caller-owned source 受理を維持し、`allow_replaceable_paths` として記録される。本番のプロビナンス機構として使ってはならない。

`MCP_WRIT_POLICY_APPROVAL_SHA256` が存在するのに malformed または不一致なら、旧互換ダウングレードが同時に有効でも起動は拒否される。オペレーターが特定の effective policy を承認対象として設定した以上、異なるバイト列を弱いファイルシステムプロビナンスへ黙ってフォールバックさせてはならない。

root 所有ファイルをユーザー書込み可能ディレクトリへ置くだけでは第 2 の条件を満たさない — ディレクトリ所有者はファイル本文を書き換えられなくてもエントリを置換できる。したがって、サンドボックス内ワークロードが書き込めるツリー内のプロジェクトローカルなポリシーは、exact effective content をダイジェストで承認しない限り（または意図的に文書化ダウングレードを有効にしない限り）、Unix ネイティブ起動では信頼されない。埋め込みデフォルトポリシーにはファイルソースがなく影響を受けない。`plan` の `policy.placement` チェックは起動前に同じ判定を警告として示す。

**Windows ネイティブ起動におけるポリシープロビナンス。** Windows にも同じ cross-session planting の問題がある。AppContainer はワークロードの package/capability SID を変えるが、トークンには起動ユーザーの SID が残り、そのワークロードが作ったファイルも通常は同じユーザー所有になる。したがって current-user 所有だけでは、オペレーターのバイト列とワークロードが置いたバイト列を区別できない。サーバー選択へ bind した後、Windows ネイティブ `run` は、exact effective digest が一致するか、ロードで取り込まれた全ファイルと canonical/spelled 両方の置換チェーン上の全構成要素が管理者制御下にある場合だけファイル由来ポリシーを受理する。管理者制御とは、SYSTEM・Administrators・TrustedInstaller が所有し、非管理者プリンシパルへ write・delete・replace・ACL control を与える DACL grant がないことである。reparse point は基底の trusted-source 検査で拒否される。`MCP_WRIT_ALLOW_REPLACEABLE_PATHS=1` は引き続き明示的で監査されるダウングレードである。

**Unix／Windows のネイティブ起動におけるファイルシステムの承認。** 相対パスのルールや差し替え可能なリンクがある場合は、オペレーター制御下のポリシーストアや `MCP_WRIT_ALLOW_REPLACEABLE_PATHS=1` を使っていても `.policy.hash` による承認が必須である。相対パスの信頼ルートはレビュー時の作業ディレクトリである。`workspace-data/**` の固定部分 `workspace-data` がこのルート内の別のディレクトリを指すリンクなら利用できる。ルート外へのアクセスが必要な場合は、対象の絶対パスを別途明示してレビューする。Windows では検証可能なローカルドライブ上のパスを使う。`/workspace` のようにドライブ名を省いてルートから書いたパスは、作業ディレクトリがあるドライブのルートを基準に解決し、ダイジェストによる承認が必要である。PSEC の OS 権限には引き続きワイルドカードを含まない絶対パスが必要である。

デフォルトまたは有効なツールにファイルシステムの許可・拒否ルールがある場合、ネイティブ起動用ダイジェストは OS と、絶対パスも含む各ルールの固定部分の解決先と識別情報を対象とする。作業ディレクトリ自身のパス・同一性・世代が対象に含まれるのは、**相対ファイルシステムルールが少なくとも 1 つ存在するときだけ**である — 相対スペルは起動時に cwd オブジェクトへ解決されるため、そのルートがどのオブジェクトだったかを承認がピン留めしなければならず、絶対パスのみのポリシーは cwd の状態を一切認証せず、一度レビューすれば任意のディレクトリから起動できる。固定部分が未作成なら、最も近い既存の祖先と未作成部分を記録する。祖先への権限は追加しない。該当するポリシーの旧ダイジェストは再レビューして更新し、承認対象が変わったとき — 相対ルールを持つポリシーでは作業ディレクトリが変わったときも — 再承認する。既存の許可ディレクトリ内へのファイルの追加だけでは、そのディレクトリの識別情報は変わらない。

ファイル ID の再利用を検出するため、開いた対象から取得した作成時刻や、ファイルシステムが提供する世代情報もダイジェストに含める。Linux の procfs ルートでは、カーネル 6.8 以降で、boot 中は再利用されない一意な mount ID と、pin 済みルート配下から読んだカーネルの boot ID を組み合わせたものも世代証拠として使える — そのマウント内ではルート inode を差し替えられないためである。boot ID はそのオブジェクトがルート自身のマウント内に存在するときだけ証拠となり、`boot_id` へ bind-mount されたファイルは mount 同一性が異なるため、バイト列が UUID 形状であっても拒否される。これらの証拠がいずれも取得できない場合、ネイティブ起動用の `.policy.hash` は `null` になる。作成時刻だけが追加情報となる環境では、同じ ID と作成時刻を持つ別の対象を区別できない。FUSE ホストの grant 対象では世代証拠自体もサーバーが作り込める — ユーザースペースファイルシステムは書き換えを跨いで作成時刻と inode 世代を不変に保てるため、そのオブジェクトの承認後変更シグナルは弱まる。grant の強制スコープは影響を受けない（いずれにせよ inode/ツリースコープであり、ファイルの*内容*は grant の認証対象ではない）が、レビュー後の変更検出が必要なツリーにはカーネル強制のファイルシステムを選ぶこと。

**ホスト側 enforcement コンポーネントのポリシープロビナンス。** コンテナ／VM 起動はホスト側のプロビナンスをゲスト内の権限として引き渡さないが、自己完結した enforcement contract を生成・注入する前にホスト側でポリシーを認証する。これは `wrap-image` / `containerize` がポリシーをイメージへ埋め込む場合、`run-image` / `hyperv` / `apple-container` / `wslc` / `windows-sandbox` がゲスト向け export を準備する場合、および `dns-gate` が enforcement に使うポリシーを bind する場合に適用される。これらの操作ではレビュー済みの `.policy.document_hash` を固定し、サーバー選択への bind 後、export・注入・listener 開始前に評価する。ダイジェストがない場合、Unix のソースは上記の root 制御ストア、Windows のソースは上記の管理者制御ストアが必要である。これらのコンポーネントは制約対象のホストワークロードを自分では spawn しないため、コンポーネント自身の uid はワークロードの資格情報ではない。したがって、リゾルバやコンテナランチャーが root で実行されていても、それだけでは root 所有の Unix ストアは拒否されない。承認変数とダウングレード変数はゲスト環境から除去される。ゲストランナーが相対パスを受理するのは、作業ディレクトリが固定の `app_dir` で、その配下を直接指す場合に限る。

**機械可読マトリクス。** `mcp-writ capability-matrix` は同じ内容を JSON で出力する — サンドボックス機構ごとの egress 層の適用状況・要求条件 id・不足機能・拒否条件の行と、`--isolation` 境界ごとの行。[capability-matrix.json](capability-matrix.json) はコミット済みの写しであり、`tests/capability_matrix.rs` が実装との差分を照合するため、本表と起動経路の報告が乖離することはない。同じカタログが `plan` の `egress_layers` の文字列と、PoC `--report` の `capability_id`/`missing` メンバにも供給される。

---

## 4. サブコマンド

### 4.1 `run` — stdio ラッパー

ローカル MCP サーバープロセスを stdio プロキシによるポリシー適用でラップする。

**使用方法:**

```bash
mcp-writ run [OPTIONS] -- <command> [args...]
```

**オプション:**

| オプション | 短縮形 | デフォルト | 説明 |
|--------|-------|---------|-------------|
| `--transport <type>` | `-t` | `stdio` | トランスポートタイプ（現在は `stdio` のみサポート） |
| `--policy <path>` | `-p` | *（デフォルトポリシー）* | ポリシー KDL ファイルのパス |
| `--verbose` | `-v` | off | ログの詳細レベルを上げる（INFO → DEBUG） |
| `--dry-run` | | off | OS サンドボックスを無効にしてサーバーを実行し、`tools/call` のポリシー違反はブロックせず記録・転送する。初見 `tools/list` の実効 blocking（既定は Critical / High）は fail-closed のまま（JSON-RPC エラー。`result` は出さない）。サーバー実行には副作用があり得る |
| `--fail-on <level>` | | `high` | `high` / `critical` / `none`。初見 / `list_changed` / `--dry-run` で CC が abort する閾値。`critical` は **High 全部** を観察へ（CC-005 だけではない）。`none` は **CC では abort しない**（危険。Critical / High も監査のみ。起動時 stderr 警告）。`--no-fail` は無い。`MCP_WRIT_FAIL_ON` より CLI が優先 |
| `--server <name>` | | 宣言された単一サーバー | 複数サーバーを定義したポリシーでは選択が必須 |
| `--audit-log <path>` | | **`logging.fail_closed`（デフォルト）時は必須** | 監査ログファイルのパス（JSONL 形式） |
| `--audit-sync` | | off | 各監査レコードを書き込みと同時に flush + fsync する — レコードごとにストレージ往復を支払う代わりに、SIGKILL 下でもライターが処理済みの最終レコードまで永続化が保たれる。`--audit-log` が必須。`--isolation windows-sandbox` では拒否。[監査の耐久性・同期モード・外部転送](#監査の耐久性同期モード外部転送) を参照 |
| `--report <path>` | | *（なし）* | 機械可読な起動レポート（計画・観測・最終結果を 1 スキーマで）を `<path>` に JSON で書き出す。出力先はワークロード起動前に検証され、書き込めない場合は起動失敗。レポート JSON は stdout へ出さない。詳しくは[起動レポートと plan レポート](#48-起動レポートと-plan-レポート) |
| `--windows-mechanism <kind>` | | `appcontainer` | Windows ネイティブ起動専用: `appcontainer` が既定。`psec` は条件付きの ProcessSecurityEnvironment 機構を選択する — 起動前に capability probe を実行し、非対応ホストや PSEC が表現できないポリシーはフォールバックせず拒否する。`--isolation windows-sandbox` との併用は拒否。Windows 以外では意味を持たない。[プラットフォーム注記（Windows）](#プラットフォーム注記windows) 参照 |
| `--linux-mechanism <kind>` | | `auto` | Linux ネイティブ起動専用: `auto` は起動時 capability probe が通りポリシーを完全に満たせるとき namespaced の TUN プロキシ経路を優先し、次に native Landlock+seccomp が要求を満たせる場合のみそれを選び、どちらも満たせなければ起動を拒否する。`namespaced`・`native` は経路を固定し、利用不可・要求未充足は暗黙の代替なしに拒否する。選択・probe 証跡（`/proc` 再マウント段階 `probe.proc_mount` を含む）・拒否理由は `plan`/`--report`/JSONL の `plan.mechanism` と `target.native_linux_mechanism`/`sandbox_mechanism` に記録される。経路のアーキテクチャは [`namespaced-run`](#411-namespaced-run--名前空間--tun-tcpudp-プロキシ-poc) 参照 |
| `--dns-upstream <ip>` | | *(`/etc/resolv.conf` で到達可能な先頭のネームサーバー)* | Linux ネイティブ起動専用: namespaced 経路の内蔵 DNS ゲートが許可クエリを転送するリゾルバ（IP リテラル — v4/v6、port 53）。名前層の要求があるのに利用可能な upstream が無い場合は弱化せず拒否する |
| `--max-frame-bytes <n>` | | `10485760`（10 MiB） | 中継両方向の 1 JSON-RPC フレームの上限 — MCP TypeScript SDK と同じ境界。上限超過のフレームはその要求だけ失敗し、セッションは落ちない（[例外](#frame-cap)を除く）。拒否は `mcp_message.denied` の `reason=frame-too-large` として監査される。0・非数値・値なしは拒否 |

**ポリシープロビナンス:** `--policy` のバイト列は起動権限である。Unix／Windows のネイティブ起動では、起動ユーザーの所有だけを根拠にするファイル由来ポリシーは拒否される。Unix では root 制御下、Windows では管理者制御下のポリシーストアを使うか、[セキュリティモデル](#2-セキュリティモデル)に記載するとおりレビュー時の `.policy.hash` を `MCP_WRIT_POLICY_APPROVAL_SHA256` に固定すること。相対パスのファイルシステムルールや差し替え可能なリンクがある場合は、`MCP_WRIT_ALLOW_REPLACEABLE_PATHS=1` でもダイジェストが必須である。

**例:**

```bash
# ポリシーを指定した基本的な使用方法
mcp-writ run --policy policy.kdl --audit-log ./audit.jsonl -- node my-mcp-server.js

# テスト用のドライランモード（OS サンドボックス無効。tools/call 違反は
# 記録されるがブロックされない。初見の実効 blocking は fail-closed のまま。
# 既定 --fail-on high）
mcp-writ run --dry-run --policy policy.kdl --audit-log ./audit.jsonl -- python -m my_mcp_server

# High 全部を観察へ（CC-002/003/005/007/008/009/011/012/014 High。CC-005 だけではない）
mcp-writ run --fail-on critical --policy policy.kdl --audit-log ./audit.jsonl -- node my-mcp-server.js

# ファイルへの監査ログ付き
mcp-writ run --policy policy.kdl --audit-log /var/log/mcp-audit.jsonl -- ./my-server
```

**セッションの終了:** クライアントが stdin を閉じると入力の終わりがサーバーに伝わり、サーバーが終了した時点でセッションも終わる。入力の終わりを無視するサーバーは、シグナルで止めるまで動き続ける。Unix では SIGINT（終了コード 130）、SIGTERM（143）、端末を閉じたときの SIGHUP（129）を受けると、サーバーのプロセスツリーを即座に kill し、セッションの cgroup を削除し、監査の終了記録を書き、`--report` を確定する。サーバーにシグナルを処理する猶予は与えない。`nohup` のように SIGHUP を無視する設定で起動した `run` は、SIGHUP を無視し続ける。

SIGKILL は捕捉できないため、`run` はまず SIGTERM で止める。SIGKILL の後は監査の終了記録がなく、`--report` は `running` のまま残る。Linux では、カーネルがサーバーのプロセス自体を kill する。サーバーが起動した別のプロセスとセッションの cgroup は残り、同じユーザーが次に私有 cgroup 付きのセッションを起動したときに片付けられる。これには `/sys/fs/cgroup` に書き込める cgroup v2 が必要で、なければそれらのプロセスは残る。親の死亡通知を自分で解除したサーバーや、cgroup 階層を読めてディレクトリをロックしたサーバーは、この後始末を避けられる。macOS にはこの通知がないため、ガードは後片付け用のプロセスを起動する。これは専用のプロセスグループで動く `mcp-writ` の複製で、ガードの終了後に、SIGTERM のときと同じくサーバーのプロセスツリーをすぐに kill する。対象はまだ動いているサーバーだけである。サーバー自体が終了した後は、そのプロセスグループの番号が別のグループを指し得るため、サーバーが起動したプロセスは残る。後片付け用のプロセスも kill された場合、サーバーは動き続ける。

**初見 `tools/list` スキャン:** ページネーション結合後、クライアントに result を渡す**前に**広告ツールをスキャンする（CC-001〜015）。ハッシュ一致でも Critical / High は免除されない。既定 `--fail-on high` では blocking 指摘（Critical / High。同一ツールの fs+net である CC-005、read 名 + write スキーマの CC-007、注釈とスキーマの矛盾である CC-011、リスト内名衝突の CC-012 を含む）は JSON-RPC エラーでセッションを abort する。`tools/list` の result は転送しない。この fail-closed は `--dry-run` でも同じ（変わるのはダイヤル後の実効 blocking だけ）。説明文は剪定・書き換えしない。クリーンなスキャン + ハッシュの後、検証後の転送処理 は hash v4 / スキャン対象フィールド（`name`、`description`、`title`、`inputSchema`、`outputSchema`、`annotations`、`icons`、`execution`、`_meta`）だけから各ツールを**再構築**する。未知の vendor キー（例: `x-system`）は落とす。非文字列の `title` はパース時点で fail-closed。既知フィールドの説明文は剪定・書き換えしない。Medium（CC-004、CC-006、CC-013、CC-014 のリモート http(s) または protocol-relative の raster アイコン、CC-015）は監査ログに `observed` として書き、`run` は止めない（既定では CC-014 の `file:` / `javascript:` / `vbscript:` / `blob:` / 非画像 `data:` / SVG は High なので abort する）。閾値は `--fail-on` / `MCP_WRIT_FAIL_ON`（後述）。ハッシュピン、検証後の転送処理、secret-overlay、Warden、`generate-policy` の `deny=#true` はダイヤルの対象外。

`notifications/tools/list_changed` は内部 re-list を起こす。通知はページ再結合、`scan_manifest`、tools-list ハッシュ検証が成功するまで転送しない。実効 blocking な CC は初見と**同じ** `--fail-on` 閾値で abort し、通知は落とす。内部 relist の JSON-RPC エラーも abort する。このとき `list_busy` はセッション abort が完了するまで下ろさないので、並行の `tools/call` はすり抜けない。リストが stale / 再検証中の `tools/call` は拒否する（fail-secure）。`last_verified` は scan + hash 成功後にだけ更新する。

**ハッシュ v4 の再ピン:** 正規化バイトの接頭辞は `mcp-guard-tools-list-v4:`。ダイジェストは `name`、`description`、任意の `title` / `inputSchema` / `outputSchema` / `annotations` / `icons` / `execution` / `_meta`（ツールごとにキーソートした JSON）を含む。v3 互換は無い。`generate-policy --live-discovery` は再ピンコメント付きの v4 `tools-list-hash` を出す。v3 でピンした既存ポリシーは再生成が必要。

**起動対象ハッシュの検証:** ポリシーの `server` ブロックに `binary-hash` / `entrypoint-hash` / `lockfile-hash` / `docker-manifest-hash` がある場合、`run` はサーバープロセスを作る前にそれらを検証する。順序は固定されている。(1) `argv[0]` を正規パスに解決する。(2) 設定された全ターゲットファイルをハッシュして照合する（`hash.verified` / `hash.mismatch` の監査イベントを出す）— `binary-hash` / `entrypoint-hash` のターゲットは後段の各段階へ引き継ぐ保持ハンドル経由で、`lockfile-hash` / `docker-manifest-hash` はパス名から 1 回の検証でハンドルは保持しない。(3) ワークロードを**束縛**する — `binary-hash` のターゲットは起動実行ファイルと正規化同一でなければならず、不一致は `hash.mismatch` で起動失敗。`entrypoint-hash` のターゲットは起動実行ファイルか最初のペイロード引数（`python server.py` の `server.py`）でなければならない。(4) spawn 直前に束縛を再実行する — 各段階の内容保証は保持オブジェクトの同一性と記録済み stamp が担い、保持ハンドル経由の再ハッシュはオブジェクトが変化したと証明できる場合、あるいはスタンプの手掛かりが不確かで保持オブジェクトが未変化でも再ハッシュされる場合 — 記録済みタイムスタンプがファイルシステムのタイムスタンプ粒度の内側にあり同一ティック内の書換を排除できないとき、あるいはファイルシステムの時計がカーネル管理でなく記録済み ctime を復元され得るとき — に限られるため、初回検証後に差し替えられたファイルは fail-closed で止まる。そして spawn は実行ファイルについてパス名ではなく **pin 済みオブジェクトそのもの** を exec する — Linux では継承される `/proc/self/fd` ディスクリプタ、その他の Unix では所有者限定ディレクトリに置いた staged コピー、Windows ではセッション中 share-mode ピンを保持した実パス — そのため最終検査後のパス名差し替えやインプレース書き換えは未検証バイトを忍ばせられない。Unix では、検証済みバイトが `#!` で始まる実行スナップショットは拒否される — スクリプトはネイティブの実行イメージではなく、カーネルが `binary-hash` 境界の外でインタプリタを選択してしまうためである。インタプリタは `binary-hash` で、スクリプトは `entrypoint-hash` で pin すること。この検査がカバーするのは `#!` の仕組みのみであり、ホストの `binfmt_misc` 登録は他のマジックバイト列をハッシュ境界外のインタプリタに対応づけ得るが、それは管理者による明示的なホスト設定であって pin のモデルの外側である。一方、ペイロードに束縛された `entrypoint-hash` のスクリプトは**実パスで起動**される — インタプリタはスクリプトを名前で開き、realpath して、そのディレクトリから兄弟・相対 import（Node の `node_modules` 祖先走査を含む）を解決するため、fd の疑似パスや兄弟のない staged コピーでは起動できない — よって実行時の保証は spawn 直前の同一オブジェクト + stamp 再検査となる（Windows では share-mode の pin がセッション中保持され、差し替え自体を抑止する — pin 済みファイルはセッション中の変更・リネーム・置換を拒否されるため、稼働中のインプレース更新も差し替えと同様に失敗する。Linux namespaced 経路では init が継承 fd 経由で pin オブジェクトを再ハッシュし、検証済みバイトを名前空間私有の tmpfs に staging してスクリプトのパスへ読み取り専用で mount することで、pin 済み内容をセッション中有効に固定する）。監査では両者を区別する: `server.connected` が `exe_exec=fd|staged|path`（`path` は Windows — share-mode pin 保持の実パス起動）と `entrypoint_exec=path` を記録する。pin されないまま残るのは、ワークロードが後から名前で開くコード（import・プラグイン・ダウンロード）である — [検査の境界](#81-検査の境界--rpc-検査とサーバー内部動作の乖離toctou)を参照。各 pin がどのチェックポイントを通過したかは起動レポートの `code_identity` に記録される。検証失敗は `Supply chain verification failed` で `run` が終了し、spawn には到達しない。`lockfile-hash` / `docker-manifest-hash` だけではプロセスを束縛できず、inline eval（`-c` / `-e` / `--eval` / `--command`、node では `-p` / `--print`、perl では `-E`。`-c'…'` のような連結形と `--eval=…` / `--print=…` の `=` 形式、python の `-Ec'…'` や perl の `-pe'…'` のようなクラスタも含む）はハッシュ束縛不能 — どちらも fail-closed。`python -m <module>` と `npx <pkg>` もペイロードを argv から束縛できない。`generate-policy` はその場合、インタプリタの `binary-hash` だけを出し、束縛できない理由を `// REVIEW:` コメントで記録する — 架空のハッシュは出さない。「最初のペイロード引数」とは、値を取る既知のオプション（`--require` / `-r`、`--import`、`--loader`、`--input-type`、`-W`、`-X` など）のオペランドを読み飛ばした後の、インタプリタ直後の最初の非オプション引数である。値を取るが一覧にないオプションがあると、そのオペランドが誤って entrypoint として pin され得るため、出力された `target=` が実際のスクリプトを指しているか確認すること。スクリプトを直接実行する形（`./server.py` や PATH 上のエントリスクリプト）ではスクリプト自体は pin されるが、`#!` 行が選択するインタプリタは pin されない — 草案は `// REVIEW:` コメントでその旨を示す。委譲型ランチャー（`env`、`py`、`npx`、`uvx` / `uv run`、`npm exec`、`docker run`、`sudo`、`timeout` など）はランチャーのバイナリだけを pin し、選択される内部コマンドが未束縛である旨を草案が記録する。ダイジェストはこのホストのファイル（インタプリタのパス、venv の python、スクリプト位置）を対象にするため、デプロイ先ホストで再計算が必要 — 草案にも REVIEW コメントでその旨を出す。サーバーまたはインタプリタを更新したら草案を再生成する。

**stdio プロキシフロー:**

```mermaid
sequenceDiagram
    participant Client as MCP クライアント (stdin)
    participant Guard as mcp-writ (Auditor)
    participant Server as MCP サーバー (子プロセス)

    Note over Guard: Warden がサンドボックスを適用<br/>(Landlock + seccomp)
    Note over Guard: 子プロセスを生成

    Client->>Guard: JSON-RPC リクエスト (tools/call)
    Guard->>Guard: ポリシーチェック + スキーマ検証
    alt 許可
        Guard->>Server: リクエスト転送
        Server->>Guard: JSON-RPC レスポンス
        Guard->>Client: レスポンス転送
    else 拒否
        Guard->>Client: JSON-RPC エラー (-32001)
    end

    Note over Guard: 監査ログエントリを書き込み
```

#### Windows Sandboxでコマンドを実行する

`run --isolation windows-sandbox` は、対話ログオン中のWindows x86-64ホストで、
専用のVMとstdio中継を使う追加経路です。対応するStore版Sandbox、Default Switch、
CLIと同じ版の `mcp-secure-runner.exe` と `mcp-writ-wsb-relay.exe` が必要です。

```powershell
.\mcp-writ.exe run --isolation windows-sandbox --sandbox-payload D:\my-server --sandbox-state D:\mcp-sandbox-state --policy sandbox.kdl --report launch.json -- server.exe
```

`--sandbox-payload` は配置物のディレクトリ、`--sandbox-state` は監査・報告・出力を
保存する既存のローカルディレクトリです。実行ファイルは配置物からの相対パスで指定し、
ゲストの `C:/mcp-secure/workload` にコピーします。補助バイナリがCLIと別の場所なら
`--sandbox-runtime` を指定します（信頼入力 — 配置した全成果物が検証に通る必要があります。
ステージ済みコピーの契約はランナー節を参照）。同じオプションの `plan` で、起動前診断ができます。
明示的なポリシーと `logging fail_closed=#true` が必須です。

ヘッドレス運用・同時起動・既存Sandboxの再利用には対応しません。平文TCPの中継は
ホストと仮想スイッチを信頼します。固定パス、終了処理、更新方法、性能と検証範囲は
[Windows Sandboxの導入・検証記録](validation/windows-sandbox-product.md) を参照してください。

### 4.2 `inspect` — バイナリ静的解析

**ネイティブ ELF または Mach-O** を解析し、リスク評価を含む能力プロファイルを生成する。

解釈系（`python` / `python3` / `node` / `npx`）およびスクリプトパス（`.py` / `.js` / `.mjs` / `.cjs` / `.ts`、または shebang）では、ネイティブバイナリを能力の正と**しない**。`inspect` はネイティブ解析をスキップし、`native analysis skipped; source payload = …` を出し、ソース / AST 経路のハンドラ能力を報告する（`--format json` の `source_tools`）。解釈系バイナリそのもの（例: スクリプト無しの `inspect /usr/bin/python3`）は unresolved であり、CPython / Node の syscall をサーバーの Intent とはしない。`-c` / `--eval` は静的解析不能であり、ソース AST もネイティブバイナリ能力もスキップして警告する。

**使用方法:**

```bash
mcp-writ inspect [OPTIONS] <binary>
mcp-writ inspect [OPTIONS] -- <command> [args...]
```

**オプション:**

| オプション | 短縮形 | デフォルト | 説明 |
|--------|-------|---------|-------------|
| `--format <fmt>` | `-f` | `human` | 出力形式: `human`、`json`、`kdl` |
| `--output <path>` | `-o` | *（stdout）* | stdout の代わりにファイルに出力する |
| `--verbose` | `-v` | off | ログの詳細レベルを上げる |
| `--project <dir>` | | *（なし）* | 権限ヒントのためにプロジェクトディレクトリを解析する（CWD フォールバックなし） |

**例:**

```bash
# 人間が読みやすい形式での解析
mcp-writ inspect /usr/local/bin/my-mcp-server

# 解釈系 / スクリプト: ネイティブ解析はスキップし、ソース / AST を能力の正とする
mcp-writ inspect --format json server.py

# インライン評価: ソース AST もネイティブバイナリ能力もスキップして警告する（generate-policy と同じ）
mcp-writ inspect -- python -c "print(1)"

# プログラムから利用するための JSON 出力
mcp-writ inspect --format json -o profile.json /usr/local/bin/my-mcp-server

# KDL 出力
mcp-writ inspect --format kdl /usr/local/bin/my-mcp-server
```

**出力内容:**

- **シンボルプロファイル**: リスク別に分類されたインポートシンボル（ネットワーク、ファイルシステム、プロセス、暗号、メモリ）
- **解決済みシステムコール**: バックワードスライシングによりレジスタ値からシステムコール番号を特定した `syscall` 命令の検出結果
- **文字列検出結果**: 抽出された URL、ファイルシステムパス、環境変数参照
- **リスクスコア**: 0〜100 の複合スコアと人間が読めるサマリ
- **リスクフラグ**: ストリップ済みバイナリ、Go ラッパー検出、機密パスアクセス
- **ターゲットと解析状態**: 検出したファイル形式 / ISA / ABI / エンディアンと、コンポーネントごとの解析状態（`analyzed` / `partial` / `unsupported` / `not_applicable` / `failed`）と理由コード。JSON では `target` と `analysis` オブジェクト、KDL では `target`・`code_region`・`analysis` ノード、human 出力では `Target:`・`Analysis:` 行。システムコールの検出 0 件は **`analyzed` のときのみ**「検出なし」を意味する。`unsupported`（例: Linux 以外の `EI_OSABI`、big-endian または ELF32 の AArch64 ELF、arm64 以外の Mach-O slice、PE コンテナ）は「システムコールを発行しない」ではなく「デコードしていない」ことを示す。理由コード `shared_libraries` の `partial` は、動的リンクされたバイナリの通常の結果である。このファイルはデコードしたが、読み込むライブラリも別にシステムコールを発行する。`partial_coverage` の `partial` は、このファイルの実行可能なバイトをすべてはデコードできなかったことを示し、該当箇所は詳細に出る。`.rodata` のように、実行可能としてマップされているだけのデータセクションは詳細に出るが、状態は変わらない。AArch64 ELF64 little-endian の Linux バイナリは x86-64 と同じ経路で解析され、`svc` 入口を AArch64 の syscall 番号表で解決する（`svc` 即値は Linux では補助情報）。
- **Mach-O / Darwin ARM64**: thin と fat（`universal`）の Mach-O を slice 単位で識別する。解析可能な plain `arm64` slice をデコードし、それ以外の slice（x86-64、arm64e、arm64_32）は個別の `unsupported` 状態を保持するため、arm64 slice だけの解析で universal 全体が検証済みには見えない。Darwin ABI では `svc #0x80` のみが syscall 入口で、番号レジスタは `x16`。非負の値は XNU の BSD syscall 表、負の値は Mach trap 表で解決する（出力では `kind="mach_trap"`、番号は符号付き）。Darwin の検出結果は生成ポリシーの Linux seccomp `allow` 行へは決して出力されず、`syscalls` セクションにはレビュー用コメントのみが残る。

### 4.3 `generate-policy` — ポリシー自動生成

バイナリ解析（Inspector）と MCP ツール検出（Legislator）を組み合わせてポリシー KDL 草案を生成する。

Legislator は同一ビルドで **MCP 2026-07-28 と MCP 2025-11-25 に明示対応**する stdio クライアントである（[MCP 2026-07-28 versioning](https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning)、[stdio プローブ](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/stdio)）。まず `2026-07-28` の `_meta` 付き `server/discover` を **使い捨ての兄弟プロセス** に送る（一部の rmcp サーバーは `initialize` 前のトラフィックで終了するため、[TypeScript SDK](https://ts.sdk.modelcontextprotocol.io/v2/migration/support-2026-07-28) も同じ方式を使う）。互換応答なら、本番の子プロセスで `2026-07-28` の必須 `_meta` 付き `tools/list` を使う。`2025-11-25` を選ぶ応答、MCP 予約外のエラー、不正応答、終了、タイムアウトなら、新しい子プロセスで `2025-11-25` の `initialize` → `notifications/initialized` → `tools/list` を試し、応答の `protocolVersion` が `2025-11-25` であることを確認する。`server/discover` または `-32022` が未実装のバージョンだけを提示した場合は明示的に失敗する。`2026-07-28` より新しい日付や `2025-11-25` より古い日付を互換とは推定しない。パーサはツールごとの `name` / `description` / `title` / `inputSchema` / `outputSchema` / `annotations` / `icons` / `execution` / `_meta` を保持する（結果エンベロープの `ttlMs` / `cacheScope` / `resultType` は無視）。`generate-policy --live-discovery` は v4 の `tools-list-hash` を書き、v3 からのアップグレード後に再ピンできるようにする。

**使用方法:**

```bash
mcp-writ generate-policy [OPTIONS] -- <mcp-server-command> [args...]
```

**オプション:**

| オプション | 短縮形 | デフォルト | 説明 |
|--------|-------|---------|-------------|
| `--binary <path>` | `-b` | *（command[0]）* | 検査対象のバイナリパス（デフォルトはコマンドの最初の要素）。サーバーがネイティブバイナリの場合だけ使い、スクリプトの場合は警告を出して無視する |
| `--output <path>` | `-o` | *（stdout）* | 生成されたポリシーをファイルに書き込む |
| `--policy-version <2\|3\|4>` | | `2` | 草案が宣言する `policy version=`。`3` と `4` は、その版の文法でそのまま読める草案を出すため、`check` は `migration: null` を報告する。`4` の草案では、権限の違うツールが別々のプロセスで動く（[ポリシー作成ガイド](policy-authoring.ja.md#policy-version4--ワーカーごとの権限先行版)を参照） |
| `--verbose` | `-v` | off | ログの詳細レベルを上げる |
| `--live-discovery` | | off | MCP サーバーを Warden サンドボックス内で実行してツールを検出する（制限環境・deny-all egress・private TMPDIR。デフォルトではない） |
| `--unsafe-unsandboxed-discovery` | | off | OS サンドボックス無し・周囲の環境のままライブ検出する — 明示的なダウングレード |
| `--unsafe-discovery-best-effort-lifetime` | | off | Warden サンドボックス内でライブ検出するが、カーネルの子孫プロセス寿命境界だけを外す — 子孫が残存し得る（回収は best-effort）。macOS / writable cgroup v2 の無い Linux 向けの中間ダウングレード。`--static-only`・`--unsafe-unsandboxed-discovery` とは併用不可 |
| `--discovery-helper <command>` | | *（なし）* | 繰り返し指定可。`git` のように、サーバー自身が起動するコマンド。macOS のライブ検出で、そのコマンドのパッケージ（説明書を除く）と、リンクしているライブラリの読み取りと実行を許可する（[プラットフォーム注記（macOS）](#プラットフォーム注記macos)を参照）。どの OS でも、`run` で起動するのに必要な、コマンド本体の読み取り許可が草案に入る。指定できるのは `PATH` 上のコマンド名だけで、パスは指定できない。`--live-discovery` を含意し、`--static-only`・`--unsafe-unsandboxed-discovery` とは併用不可 |
| `--static-only` | | **on** | サーバーを実行せず、バイナリ検査のみ |
| `--project <dir>` | | *（なし）* | 権限ヒントのためにプロジェクトディレクトリを解析する（明示ディレクトリまたはスクリプトの親のみ。CWD フォールバックなし） |
| `--self-test` | | off | 草案のあと、サーバーを **Warden 経由**で起動し（制限付き環境と専用 TMPDIR、8 秒）、Auditor / Warden の証拠を集める。Auditor プローブは `checker::check_request`（実プロキシではない）。Warden `pass` は Linux のみで、拒否対象のパスをサーバー自身が開こうとしたことをカーネルが通知し、それを拒否した場合に限る。起動失敗は `inconclusive` であり `skipped` ではない。`probe-policy:` で診断用 overlay と元ドラフトを区別する。ドラフト補助のみ — ポリシーは自動適用しない。`--unsafe-unsandboxed-discovery` は使わない |

**例:**

```bash
# 静的解析のみのポリシー草案を stdout に生成（サーバーは起動しない）
mcp-writ generate-policy -- node my-mcp-server.js

# ライブ tools/list 検出を明示的に有効化する
mcp-writ generate-policy --live-discovery -- node my-mcp-server.js

# 明示的なバイナリパスを指定してファイルに保存
mcp-writ generate-policy --binary ./target/release/my-server --output policy.kdl -- ./target/release/my-server

# ドラフトに対する Warden 付き証拠（stdout には引き続き KDL。終了 0 = 証拠あり、2 = 不足、1 = パース / 生成失敗）
mcp-writ generate-policy --self-test -- python server.py
```

`--self-test` は必ず草案を出したあと、stderr に `auditor: pass/fail` と別行の `warden:` を出す。Auditor プローブは、deny ツール、スキーマ外の呼び出し、秘密パス、サーバープロセスにだけ許可したパスが拒否されることを確かめ、許可した各ツールへの見本の呼び出しを 1 回試みる。パスを取らないツールは受け付けなければならない。許可の追加待ちのツールと、スキーマから見本を作れなかったツールは、失敗とせず名前を示す。秘密パスは、親ディレクトリをツールに許可した状態でも試し、データを足した後も overlay が効くことを示す。パスを取るのに試せなかったツールは名前を示す。Auditor プローブの詳細は checker の結果であり、実プロキシの観察ではない。JSON-RPC のポリシーエラー、MCP の `isError`、捏造した `EACCES` 文言は Warden pass にしない。Warden `pass` は Linux だけで出る。ハンドシェイクと制御呼び出しに成功し、サーバー自身がプローブ対象のパスを開こうとしたことを seccomp のユーザー通知でカーネルが知らせ、監視側が `EACCES` で拒否した場合に限る。プローブ呼び出しへの応答は、この証拠の代わりにならない。応答の `id` が違う場合や、時間内に応答がない場合は `inconclusive` になる。制御呼び出しには `read_file` というツールを使い、この名前のツールを許可していない草案は `inconclusive` になる。非 Linux では子が起動できれば `warden: skipped`、起動失敗なら `warden: inconclusive`。stderr には `spawn:` があり、Linux では診断用 overlay（元ドラフトではない）を示す `probe-policy:` もある。草案の自動適用はしない。

**草案に出る解析の抜け:** 解析できなかった部分は `// REVIEW:` コメントになる。見つからなかった能力を「能力がない」と読み違えないためである。

| マーカー | 意味 |
|---|---|
| `syscall-analysis` | システムコール解析が `analyzed` ではない。動的リンクされたネイティブサーバーには必ず付く。ライブラリが発行するシステムコールが一覧に入らないためである。 |
| `syscall-unresolved` | 番号を特定できない、または番号に対応する名前がないシステムコールがある。どの `allow` 行にも含まれない。 |
| `launch-syscall` | 一覧に `execve` がない。サーバーの起動に必要なので、`plan` と `run` はこのポリシーを拒否する。追加すると、サーバーが別のプログラムを起動することも許可される。インタプリタの場合は、スレッドの起動に必要な `clone` と `clone3` も挙げる。 |
| `syscall-dangerous` | `ptrace`、`mount`、`bpf`、`io_uring_setup` など、他のプロセス、カーネル、ホストの設定に手が届くか、サンドボックスを回避できるシステムコールがバイナリにある。草案は名前を挙げるが、許可はしない。 |
| `readable-key` | 許可した証明書ディレクトリ（`/etc/ssl/certs` など）に、秘密鍵らしい名前のファイル（`*.key`）があるか、サーバーのバイナリにその名前がある。ディレクトリの許可で読めるため、鍵を移すか、サーバーが読む証明書だけを許可する。 |
| `static-analysis` | シンボルか文字列の解析が不完全、またはサーバーのコードをまったく解析していない（読めないソース、インラインコード、`npx` などのランチャー）。 |

**草案の起動対象ハッシュ:** `server "auto-generated"` ブロックは、`run` が束縛するのと同じ起動対象をピンする。`binary-hash` は解決済み `argv[0]`（ネイティブのサーバーバイナリ、または `python server.py` / `node index.js` のインタプリタ）を対象にし、`entrypoint-hash` は最初のペイロード引数がスクリプトファイルのときにそれを対象にする。ダイジェストは**このホスト**のもの — 草案内の REVIEW コメントが、デプロイ先ホストでの再計算と、サーバーまたはインタプリタ更新時の草案再生成を促す。argv からペイロードを束縛できない起動形 — `python -m <module>`、`npx <pkg>`、inline eval（`-c` / `-e` / `--eval` / `--command`、連結・`=` 形式を含む）— では架空のハッシュを出さず、`// REVIEW:` コメントで理由を記録する。`run` 側の強制は[起動対象ハッシュの検証](#41-run--stdio-ラッパー)を参照。

**草案のランタイム既定:** 起動 argv がモデル化済みインタプリタ（`python`/`py`、`node`、`npx` — スクリプトペイロード、`python -m <module>`、inline eval）を指す場合、解釈系サーバーが実際に起動できるよう `defaults` へ argv 由来の事実を投入する。`syscalls` にはインタプリタ共通の Linux ベースライン（`examples/policies/runtime/<rt>.kdl` と同じ許可リスト。`extends` は不要）を埋め込み、`filesystem` には解決済み起動から導いた読み取り許可を足す — 解決済みインタプリタのディレクトリとインストール prefix、`argv[0]` 表記位置の prefix（venv の `bin/python` シンボリンクは `site-packages` を抱えるツリーを指し、その `pyvenv.cfg` の `home=` はコピー型 `python.exe` からは見えないベース prefix を指す）、ペイロードの import が解決されるパッケージツリー（`node_modules` の親、または最寄りの `package.json` / `site-packages` 祖先）、および共有ベースラインファイルが Linux で列挙するホストパス（`/usr/lib`、`/proc`、`/etc/ssl` の証明書と `openssl.cnf`（`private` ディレクトリは含まない）、`/dev/null` mode=write、Python の TZDB 検索パス）。ファイルシステムのルート、ホームディレクトリ、無関係なプログラムが共用するディレクトリ（`/tmp`、`/etc`、`/opt`、`~/.local`、`~/Downloads` など）は許可しない。その直下に置いたスクリプトやインタプリタはファイル単体で（隣のモジュールは含まない）、そこへインストールしたパッケージは `node_modules` と `package.json` だけ、インタプリタは `lib`・`lib64`・`pyvenv.cfg` だけを許可する。何も許可できなかったディレクトリは草案のコメントに名前が出る。各シード行には `// seeded from <事実>` の由来コメントと `// REVIEW: runtime-seed:` マーカーが付く — サーバーが実際に読む行だけ残して削る。データ・作業ディレクトリは推測せず、オペレータの許可に任せる。コメントアウトされた `environment` 雛形がランタイム別の固定候補（`NODE_EXTRA_CA_CERTS`、`REQUESTS_CA_BUNDLE`、プロキシ変数など）を列挙する — 草案は何も有効化しないため、名前をアンコメントするまで子の制限環境は変わらない。値と宛先は推測せず、候補名を親環境から走査して集めることもしない。モデル化済みファミリを名指さない起動 — ネイティブバイナリ、`env` 越しや改名されたインタプリタ — には何も投入せず、`defaults` の出力は変わらない。

**草案のツール引数（version 2 と 3）:** `defaults.filesystem` の許可はサーバープロセスを起動するためのもので、呼び出し側が指定してよいパスではない。そのため草案は `server-defaults { filesystem { allow none=#true } }`（version 3 の草案では `replace=#true` 付き）で全ツールを閉じる。インタプリタに必要な許可を通じて `/proc/self/environ` を読む呼び出しは通らない。パスを取らないツールには `filesystem { require-path #false }` が付き、そのまま呼び出せる。パスを取るツールには `// REVIEW: tool-paths:` マーカーが付き、`filesystem { allow "/data/**" mode="read" }` のように対象データをツール内へ足すまで、すべての呼び出しを拒否する。`defaults.filesystem` に足すだけではツールには開かない。Linux ではツール内の `allow` がプロセスにも許可されるため、それだけで足りる。macOS と Windows では `defaults.filesystem` にも同じパスが要る。パスを取るかどうかは `inputSchema` の引数名で判断し、スキーマがない場合（静的な草案）はソースがファイルを使うかで判断する。

version 4 の草案では、起動用の許可は `runtime { filesystem }` にあり、呼び出し側がそのパスを指定できることはない。`server-defaults` も付かない。ツールのデータは、どの OS でもツール内に足す。version 4 は `defaults.filesystem` を拒否する。

**ロード時の未解消 `// REVIEW` マーカー:** ポリシー内に残った `// REVIEW` マーカーは、未完了のオペレータ作業を意味する — デプロイ先ホストで再計算されていないハッシュ、生成器が pin できなかったペイロードなど。ポリシーのロードは、ルートファイルと `extends`/`include` が取り込む全ファイルにわたりマーカーを数え（`//` 行コメントと `/* */` ブロックコメント、KDL ノードと同じ行のマーカーを含む。引用・複数行・raw 文字列内の `REVIEW` は文字列でありマーカーではない）、`MCP_WRIT_REVIEW_MODE` に従って扱う。`warn`（既定。未設定・空も同じ）は各マーカーのファイルと行を stderr に出して続行する。`refuse`（別名 `strict`）はロードをポリシー検証エラーで失敗させ、未レビューの草案が起動に到達しないようにする。`off` は意図的に保持する草案向けに警告を黙らせる。不明な値は fail-close で `refuse` になる。例外は `check`（[§4.15](#415-check--ポリシードリフト再検証)）のみ — モードを強制せず、常にマーカーを drift として帯域内に報告する。

**ポリシー生成フロー:**

```mermaid
flowchart LR
    subgraph Inspector
        B[MCP サーバーバイナリ] --> EP[ELF/Mach-O パーサー<br/>goblin]
        EP --> SY[シンボル解析]
        EP --> DI[逆アセンブリ<br/>iced-x86 / yaxpeax-arm]
        DI --> SL[バックワードスライシング]
        SY --> CP[能力プロファイル]
        SL --> CP
        B --> ST[文字列抽出]
        ST --> CP
    end

    subgraph Legislator
        CMD["MCP サーバーコマンド"] --> PROBE["兄弟プローブ<br/>server/discover"]
        PROBE -->|2026-07-28| TL["tools/list + _meta"]
        PROBE -->|2025-11-25| INIT["initialize + initialized"]
        INIT --> TL2["tools/list"]
        TL --> HE[ヒューリスティクスエンジン]
        TL2 --> HE
        HE --> IP[意図プロファイル]
    end

    CP --> XV[交差検証]
    IP --> XV

    XV -->|ケース A: 正当| AL[許可された権限]
    XV -->|ケース B: 過剰| BL[ブロックされた権限]
    XV -->|ケース C: 不審| WA["deny=#true + // REVIEW: コメント<br/>レビュー完了まで拒否"]

    AL --> PG[ポリシー生成器]
    BL --> PG
    WA --> PG
    PG --> PT[policy.kdl 草案]
```

**交差検証のケース:**

| ケース | 意味 | ポリシーアクション |
|------|---------|---------------|
| **A** | 能力が意図に一致 — 権限が正当 | 許可。草案は一致した組を示し（`// Matched: … [Case A]`）、`side_effect` には `execute`・`write`・`network`・`read_only` の順で最初に当てはまるものを書く。データベースアクセスは `network` として扱う |
| **B** | ネイティブバイナリ: どのツールも必要としない能力がプログラムにある。ソースのペイロード: ツールがプロセスを起動するのに、名前が照会のように読める（`get_…`、`read_…`）か、定義がそれに触れていない | ネイティブバイナリ: その区分のシステムコールを `allow` に入れず、`// REVIEW: syscall-blocked:` か `// NOTE:` のコメントで名前を挙げる。ソースのペイロード: ツールを `deny=#true` にして `// REVIEW: blocked-capability:` を付ける |
| **C** | 意図は必要としているがバイナリ / AST に証拠がない — 不審または動的 | `deny=#true` と `// REVIEW:` コメント — 人がレビューするまでツールは拒否のまま。**`side_effect` は書かない** — 人が `side_effect`（と関連サブポリシー）を足すまで、`read_only`×URL 強制と軌跡の武装は効かない。overlay と初見スキャンは独立して適用される |

ソースのペイロードでは能力をツールごとに証明するため、意図と一致しなくても許可になることがある。比較できるツール定義がない場合（`--live-discovery` なし）や、定義から意図を読み取れない場合は、ソースだけから証明した能力であることをコメントに書く。能力が何も見つからず、定義もないツールはコメントで名前だけを挙げる。一覧に載らないため、呼び出しは拒否される。定義が別の能力を示す場合や、最後まで走査しても見つからない権限を示す場合は、`// REVIEW: intent-mismatch:` を付ける。ネイティブバイナリでは、証明できない権限が 1 つあればツール全体がケース C になる。

ソースのペイロードでは、解決できない名前が 1 つあればケース C になる。サーバー内の別モジュールから import した関数、解析器の一覧にないライブラリ、`eval` に到達するハンドラはツールごと拒否し、レビューすべき名前と、そこまでに見つかった能力をコメントに列挙する（解析対象は 1 ファイルのみ）。解析の作業量にも上限がある。入れ子や閉じていない括弧のせいで、サイズに見合わない作業量になるファイルは最後まで読まず、その中のツールをすべて拒否し、上限に達したことを警告に出す。バイナリ / AST 証拠のないツール（ケース C / 未束縛ハンドラ）は草案でも拒否のままである。overlay と初見スキャンは効くが、`side_effect` 付き検査は人が埋めるまで効かない。ディスパッチャ型サーバー — ツールごとのハンドラではなく `@server.call_tool()` / `setRequestHandler` の単一エントリポイントに全呼び出しを集める形 — では、静的な束縛がハンドラ本体を個別ツール名へ対応付けられないため、**全ツールがケース C** になる。この場合、草案はレビュー待ちの `deny=#true` 一色になる。

**動作を隠すコード:** ソース解析が扱うのは通常のコードであり、解析を欺くために書かれたコードに対する保証ではない。`const g = a.x[k]; g(text)()` は `k` が `"constructor"` なら任意の文字列をコードとして実行するが、データの読み取りと見分けられない。`run` の OS サンドボックスを頼りにし、許可は必要な範囲に絞ること。Node 自身にも、スクリプトの前に置くオプションでこうしたコードを拒否させられる:

| オプション | 拒否するもの | 注意 |
|---|---|---|
| `--disallow-code-generation-from-strings` | `eval` と `new Function`（上の例のように間接的に届く場合を含む） | `vm` モジュールは対象外。`ajv` のようにコードを生成するライブラリは、生成の時点で失敗する |
| `--permission --allow-fs-read=<path>` | 子プロセス、ネイティブアドオン、ワーカー、指定したパス以外のファイル | サーバー自身のパッケージのパスも必要。Node 22 と 24 では外向き通信は制限されない。`--allow-fs-read=<path>` は `=` でつなぐ。空白で区切るとスクリプトとオプションの値を区別できず、`entrypoint-hash` が出力されない |

草案は、ペイロードが Node のスクリプトのときにこれらのオプションを示す。許可したツールがプログラムを実行する場合、`--permission` は示さない。サーバーが必要とするものがあれば `--allow-child-process`・`--allow-addons`・`--allow-wasi`・`--allow-worker` を加える。

出力された全ツールが根拠を欠く場合、草案の冒頭の `// NOTE` がそのことと、よくある理由を示す。ハンドラが解析対象のファイルの外や解析器の知らないコードに到達する場合と、ツール名が文字列リテラルとしてハンドラに結び付いていない場合（ディスパッチャ）である。各ツールに当てはまる理由は、そのツールの `// REVIEW:` マーカーに出る。NOTE は運用者が引き受ける確認事項も列挙する: 許可判断はツール単位で行う — レビューして残すツールだけ `deny=#true` を外し、残したツールには `side_effect`（と必要な下位ポリシー）を手で書く。整合性の拠り所は `tools-list-hash` pin — `--live-discovery` が返した `tools/list` のダイジェスト — で、`check` と `run` が以後もライブサーバーと照合するため、公表ツール群の後日の変化は drift として現れる — ライブ検出なしで pin が出なかった草案では、その旨と `--live-discovery` か別のレビュー済み整合性手段を求める文に変わる。サーバー更新時は別ファイルに再生成して差分レビューする（[§8.2](#82-ランチャー型起動のピン留めnpxpython--m-など) 参照）。**一部**のツールだけ根拠を欠く草案では、冒頭に `K/N tools in this draft carry no capability grounding` と件数を示す。

### 4.4 `wrap-image` — コンテナラッピング

既存の MCP サーバーコンテナイメージを `mcp-secure-runner` を PID 1 としてラップする。

**使用方法:**

```bash
mcp-writ wrap-image [OPTIONS] <image>
```

**オプション:**

| オプション | 短縮形 | デフォルト | 説明 |
|--------|-------|---------|-------------|
| `--policy <path>` | `-p` | `./policy.kdl` | イメージ内 `/etc/mcp-secure/policy.kdl` にコピーするポリシー KDL |
| `--tag <tag>` | `-t` | `<image>-secured:latest` | 出力イメージタグ |
| `--engine <kind>` | `-e` | *（自動検出）* | コンテナエンジン: `docker`、`podman`、`buildah`、または WSL ≥ 2.9.3 の Windows x86-64 ホストでの `wslc`（明示選択のみ。自動検出では選ばれない。`wslc build -f/-t/--no-cache` でビルド） |
| `--runner-binary <path>` | | *（自動検出）* | 埋め込む `mcp-secure-runner` バイナリ |
| `--output-dockerfile <path>` | | *（なし）* | 生成した Dockerfile を書き出して終了（ビルドしない） |
| `--server <name>` | | 宣言された単一サーバー | イメージに埋め込むサーバーポリシーを選択 |
| `--crt-dll <path>` | | *（自動検出）* | ランナーの隣に app-local で同梱する MSVC 再頒布 DLL（Windows ゲスト専用・繰り返し可） |
| `--no-cache` | | off | エンジンのビルドキャッシュを無効にする |

**ワークフロー:**

1. 元イメージを検査して `ENTRYPOINT`／`CMD` とゲスト OS を抽出する — ゲスト OS が以下のレイアウト契約全体を選択する
2. 以下の内容の Dockerfile を生成する:
   - 元イメージをベースとして使用（`FROM`）
   - `mcp-secure-runner` バイナリをゲストのランナーパスへコピー（Linux: `/usr/local/bin/mcp-secure-runner`、Windows: `C:/mcp-secure/mcp-secure-runner.exe`）
   - `policy.kdl` をゲストのポリシーパスへコピー（`/etc/mcp-secure/` または `C:/etc/mcp-secure/`）
   - Windows の場合のみ: 必要な MSVC CRT DLL をランナーの隣へ app-local コピー — Server Core は CRT を同梱しないため、MSVC ビルドのランナーはこれがないとローダーで失敗する
   - 元の `ENTRYPOINT`/`CMD` を環境変数として保存
   - `mcp-secure-runner` を新しい `ENTRYPOINT` に設定
3. Docker、Podman、または Buildah を使用してセキュア化されたイメージをビルドする

Windows ベースイメージは Windows 版（`# escape=\`、JSON 形式の `COPY`／`ENTRYPOINT`、`RUN`／`chmod` なし）を、Linux ベースは OCI 版を生成する。埋め込むバイナリはゲストに一致する必要があり、Windows には PE `.exe`、Linux には ELF を要求する — 形式やアーキテクチャの不一致はビルド前に拒否される。

なおゲスト内のファイルシステム制御（Windows では AppContainer DACL）がワークロードへ自動付与するのは起動実行ファイル自体と祖先ディレクトリの traverse のみです。ワークロードが自身の exe の隣に配置した DLL・データファイルを読むには、そのインストールディレクトリをポリシーの `filesystem allow` で許可する必要があります（例: `allow "C:/probe" mode="read"`）。

**コンテナラッピングフロー:**

```mermaid
flowchart TD
    OI["元イメージ<br/>(例: node:20-slim)"] --> DII["docker image inspect"]
    DII --> EP["ENTRYPOINT / CMD の抽出"]

    EP --> DF["Dockerfile の生成"]
    DF --> |"FROM original-image"| BUILD
    DF --> |"COPY mcp-secure-runner"| BUILD
    DF --> |"COPY policy.kdl"| BUILD
    DF --> |"ENV MCP_ORIG_ENTRYPOINT=..."| BUILD
    DF --> |"ENV MCP_ORIG_CMD=..."| BUILD
    DF --> |"ENTRYPOINT mcp-secure-runner"| BUILD[コンテナビルド]
    BUILD --> SI["セキュア化されたイメージ<br/>(original-image-secured)"]
```

**エンジン選択:**

| エンジン | 備考 |
|--------|-------|
| Docker | デフォルト。最も広く利用されている |
| Podman | ルートレスコンテナをサポート |
| Buildah | ビルド専用エンジン（`run` はサポートしない） |

### 4.5 `run-image` — セキュア化されたコンテナイメージの実行

ポリシーとログのボリュームマウントを使用して、事前にラップ済みのコンテナイメージを実行する。

**使用方法:**

```bash
mcp-writ run-image [OPTIONS] <image>
```

**オプション:**

| オプション | 短縮形 | デフォルト | 説明 |
|--------|-------|---------|-------------|
| `--engine <kind>` | `-e` | *（自動検出）* | `container`/`kata`/`hyperv` 隔離向けのコンテナエンジン: `docker` または `podman`、または Windows x86-64 ホストでの `wslc`（明示選択が必須。自動検出では選ばれず、docker/podman の暗黙の代替にもならない。`container` 隔離と linux/amd64 イメージと組み合わせ、ユニットは WSL のユーザーごとの共有セッション VM 内で動く — substrate の配管であり隔離境界ではないため、レポートは `unit=container` を記録し `vm` とは記録しない。`buildah` は実行不可。`hyperv` は docker のみ — 非 docker 選択は拒否される。`wslc` は他の隔離方式と非 Linux/amd64 ゲストを拒否する）。`apple-container` には適用されない — 同基盤は Apple 独自の `container` CLI が駆動するため `--engine` 指定は拒否される |
| `--isolation <kind>` | | `container` | ワークロードの隔離方式（エンジンとは別に選択）: `container` は解決済みエンジン上の通常 OCI コンテナ（既定）。`kata` は `docker run --runtime kata` でワークロードを専用 Kata Containers VM 内で実行する — dockerd に `kata` runtime が登録され `/dev/kvm` と `/dev/vhost-vsock` が存在する Linux ホストが前提（[Kata 検証記録](validation/kata.md) 参照）。対象エンジンは docker のみで、前提が欠ける場合は起動を拒否する。`apple-container` は Apple の `container` ツール経由でワークロードを専用 Virtualization.framework Linux VM 内で実行する — `container system` が稼働する macOS 26+ Apple Silicon ホストと linux/arm64 イメージが前提（[Apple container 検証記録](validation/apple-container.md) 参照）。他の OS/アーキテクチャはエミュレーションせず拒否し、イメージの build は `run-image` ではなく明示的な `container build` 手順に留まる。`hyperv` は `docker run --isolation hyperv` でワークロードを専用 Hyper-V ユーティリティ VM 内で実行する — Windows-containers モード（`OSType=windows`）の docker エンジンと Hyper-V スタック（`vmcompute`/`hns` サービス）を持つ Windows x86-64 ホスト、およびホストのビルドより新しくない OS ビルドを記録した windows/amd64 イメージが前提（[Hyper-V 検証記録](validation/windows-hyperv.md) 参照）。デーモンが適用した隔離はワークロードを信用する前に `HostConfig.Isolation` から読み戻されるため、process isolation への暗黙代替は拒否されユニットを破棄する。`windows-sandbox` は `run` のコマンド／配置物経路を使うため `run-image` では拒否する（[導入・検証記録](validation/windows-sandbox-product.md)） |
| `--policy <path>` | `-p` | `./policy.kdl` | ポリシー KDL ファイルのパス（`/etc/mcp-secure/policy.kdl` に読み取り専用でマウント） |
| `--server <name>` | | 宣言された単一サーバー | マウントするサーバーポリシーを選択 |
| `--runner-binary <path>` | | *（自動検出）* | イメージのランナーパスへ読み取り専用でマウントするホスト側 `mcp-secure-runner` — ゲスト enforcement が実行するバイト。既定解決は `MCP_SECURE_RUNNER_PATH`、次に mcp-writ バイナリ隣の `runners/<dist-name>`。ホスト認証済みランナーが解決できなければ起動を拒否する — イメージ内のランナーバイトは enforcement の権威ではなく、イメージダイジェスト pin もそれを enforcement コンポーネントとして認証しない |
| `--allow-mutable-tag` | | off | 必須の `@sha256:<digest>` に代えて変更可能なタグを許可 |
| `--log-dir <path>` | | *（なし）* | 永続化するコンテナログファイルのディレクトリ（`/var/log/mcp-secure` にマウント）。`--log-dir` なしで `--report` を要求した場合は、レポート整合性をホストで検証するためだけに、起動専用の監査証拠ディレクトリが同じゲストパスへマウントされ、起動 staging とともに削除される |
| `--report <path>` | | *（なし）* | 起動レポート（計画＋ホスト観測＋最終結果。`run --report` と同一スキーマ）を `<path>` に JSON で書き出す。出力先はエンジン呼び出しの前に検証され、書き込めない場合は失敗。ゲスト側の制御適用はホストが推測して記録せず、ホスト認証済みランナーが `guest-report-1` と `guest-report-auth-1` の両方の能力を持つ場合のみ、認証済みゲストレポートをゲスト監査ストリームと照合したうえで `guest` フィールドに添付される。`--report` 指定時にいずれかの能力を欠くランナーは起動前に拒否される。v4 のポリシーが複数のプロセスを要する場合は、`--report` の有無によらず `workers-1` の能力も要り、`wrap-image` と `containerize` でも同じである。ツールの宛先を限る場合は `destinations-1` も要り、Docker と Podman では `run-image` が `--cap-add SYS_PTRACE` を付ける |
| `--verbose` | `-v` | off | 詳細出力を有効にする |
| `--max-frame-bytes <n>` | | `10485760`（10 MiB） | ゲスト Auditor の JSON-RPC フレーム上限。`run --max-frame-bytes` と同義。`MCP_WRIT_MAX_FRAME_BYTES` でランナーへ渡る — イメージに焼き込まれた値は起動時にクリアされ、ホストが選んだ上限だけが適用される |

**ポリシープロビナンス:** ホストは自己完結したゲスト contract を export する前に、ファイル由来ポリシーを bind して認証する。[セキュリティモデル](#2-セキュリティモデル)に記載するとおり、レビュー済み exact effective digest か、root／管理者制御下のオペレーターストアを使うこと。ダイジェストはゲスト内の権限として転送されない。

**例:**

```bash
# ラップ済みイメージの実際のレジストリダイジェストを指定
mcp-writ run-image --log-dir ./logs my-mcp-server-secured@sha256:<digest>

# 明示的なエンジンとログディレクトリの指定
mcp-writ run-image --engine podman --policy /etc/mcp/policy.kdl --log-dir /var/log/mcp my-mcp-server-secured@sha256:<digest>

# デバッグ用の詳細モード
mcp-writ run-image -v --policy custom-policy.kdl --log-dir ./logs my-server-secured@sha256:<digest>
```

`<digest>` は実際の値に置き換えてください。レジストリダイジェストのないローカルイメージでは、`--allow-mutable-tag` でタグの利用を明示できます。イメージのエントリポイントはゲスト契約のランナーパス（Linux: `/usr/local/bin/mcp-secure-runner`、Windows: `C:/mcp-secure/mcp-secure-runner.exe`）である必要があります。イメージ OS は定義済みのゲスト契約（Linux または Windows）で、かつ選択した隔離バックエンドが起動可能である必要があります。Windows イメージには Hyper-V バックエンドとそのホスト前提が必要です。Windows Sandbox は前述のコマンド／配置物経路を使います。`--report` を使うには、ホスト認証済みランナーが `guest-report-1` と `guest-report-auth-1` の両方の能力を備えている必要があります（能力マーカーはマウントするホスト側バイトからだけ読み取ります）。`wrap-image`／`containerize` は能力付きランナーを埋め込む際に `MCP_WRIT_RUNNER_CAPS` ENV を情報用のビルドメタデータとして書き込みますが、その ENV が要件を満たすことはありません。

エントリポイントパスは identity ではなく *パス契約* です。ダイジェスト pin はどのワークロードイメージを実行するかを認証しますが、そのパスにあるバイトが真正の `mcp-secure-runner` であることは認証しません。`run-image` はホスト側でランナー（`--runner-binary`、`MCP_SECURE_RUNNER_PATH`、またはバイナリ隣の `runners/` ドロップ）を必ず解決し、そのランナーをランナーパスへ読み取り専用でマウントして、能力マーカーをそのマウント対象バイトから読み取ります。したがってゲスト enforcement は常にホストが認証したコードを実行します。イメージの `MCP_WRIT_RUNNER_CAPS` env は情報用ビルドメタデータにすぎず、信頼の根拠にはなりません。ホスト認証済みランナーが解決できない場合、ポリシーの `docker-manifest-hash` pin にイメージダイジェストが一致しても、埋め込みランナーを代替として使わず起動を拒否します。

オペレーター選択のオーバーライド（`--runner-binary` または `MCP_SECURE_RUNNER_PATH`）はインストールパスのプロビナンスを持たないため、一致する `MCP_WRIT_RUNNER_SHA256` pin がある場合にだけ受理されます。malformed または不一致の pin はパスプロビナンスへフォールバックせず fail-closed します。バイナリ隣の `runners/` ドロップから自動解決されるランナーは、信頼パス walk で検証されるパッケージインストール自体をプロビナンスとするため pin は不要です。

**起動の終了:** Unix では SIGINT（終了コード 130）、SIGTERM（143）、SIGHUP（129）を受けると、`run-image` はコンテナと準備用の一時ファイルを削除し、`--report` を `interrupted` で確定する。コンテナには猶予を与えずに kill するため、ゲストレポートは回収しない。コンテナの起動中に届いたシグナルは、エンジンがコンテナを作成した時点で効く。`nohup` のように SIGHUP を無視する設定で起動した `run-image` は、SIGHUP を無視し続ける。

SIGKILL は捕捉できないため、`run-image` はまず SIGTERM で止める。SIGKILL の後は `--report` が書かれない。Linux では、エンジンの CLI が SIGTERM を受け取ってコンテナへ渡し、コンテナは runner の猶予時間内に終了する。CLI も同時に kill された場合、入力の終わりを無視するサーバーのコンテナは動き続ける。macOS では CLI にこのシグナルが届かないため、起動ごとに後片付け用のプロセスを起動する。これは専用のプロセスグループで動く `mcp-writ` の複製で、ガードの終了後にコンテナを猶予なしで削除し、準備用の一時ファイルも削除する。CLI も同時に kill された場合も同じである。Linux で残ったコンテナと、後片付け用のプロセスも kill された macOS で残ったコンテナは、同じユーザーが同じエンジンと `TMPDIR` で次に `run-image` を起動したときに、準備用の一時ファイルとともに削除される。Windows にはこの回収がなく、一時ファイルとそのようなコンテナは残る。

**ボリュームマウント:**

| ホストパス | コンテナパス | モード |
|-----------|---------------|------|
| `--policy` の値 | `/etc/mcp-secure/policy.kdl` | 読み取り専用（`:ro`） |
| `--runner-binary` の値（または自動検出されたランナー） | ランナーパス（Linux: `/usr/local/bin/mcp-secure-runner`、Windows: `C:/mcp-secure/` ディレクトリ） | 読み取り専用（`:ro`） |
| `--log-dir` の値（指定時） | `/var/log/mcp-secure` | 読み書き可能（永続監査ログ） |
| 起動専用の私有一時ディレクトリ（`--report` 指定かつ `--log-dir` なしの場合のみ） | `/var/log/mcp-secure` | 読み書き可能（ゲスト監査証拠チャネル） |
| 私有一時ディレクトリ（`--report` 指定かつランナー対応時のみ） | `/run/mcp-secure/report` | 読み書き可能（ゲストレポート専用） |

---

### 4.6 `containerize` — ソースからのビルド

ソースディレクトリから MCP サーバーのイメージを作り、ポリシーと Linux 用 `mcp-secure-runner` を組み込む。Node.js、Python、ネイティブの構成を検出する。未対応の構成ではベースイメージの指定と、解決可能な起動コマンドが必要である。

```sh
mcp-writ containerize --source-dir ./server --policy policy.kdl --tag my-server-secured:local
```

| オプション | 短縮形 | デフォルト | 説明 |
|---|---|---|---|
| `--source-dir <path>` | `-s` | 必須 | MCP サーバーのソースディレクトリ |
| `--policy <path>` | `-p` | 必須 | 埋め込むポリシー |
| `--tag <tag>` | `-t` | ソースディレクトリ名から生成 | 出力イメージのタグ |
| `--base-image <image>` | `-b` | ソースから検出 | ベースイメージの上書き |
| `--engine <kind>` | `-e` | 自動検出 | `docker`、`podman`、`buildah`、または WSL ≥ 2.9.3 の Windows x86-64 ホストでの `wslc`（明示選択のみ。自動検出では選ばれない。`wslc build` でビルド） |
| `--server <name>` | | 宣言された単一サーバー | サーバーポリシーの選択 |
| `--output-dockerfile <path>` | | なし | ビルドせず Dockerfile を出力 |

**起動コマンド:** `package.json` があれば `main`、なければ `bin`（`npx .` で起動）、それもなければ `index.js` を起動する。Python では `main.py`、`app.py`、`server.py`、`__main__.py`、`app` パッケージ（`app/__main__.py`）のうち最初に見つかったものを起動し、`requirements.txt` はなくてもよい。開発ツール用で起動するものがない `package.json` は、あっても妨げにならない。JSON として正しくない `package.json` があると Node.js は起動しないため、エラーで止まる。ただし、`requirements.txt` などの構成ファイルと起動するスクリプトが Python 側にそろっていれば、Python サーバーとして起動する。起動するファイルがなければ、エラーで止まる（シンボリックリンクはコピーされないので、ないものとして扱う）。TypeScript のプロジェクトは先にビルドしておく。

**依存パッケージはインストールしない。** インストールするとビルド中に第三者のコードが動くためである。`node_modules`、`venv`、`.venv` などドットで始まるディレクトリもコピーしない。パッケージが必要と思われる場合は、その旨の note を表示する。次のどちらかの方法で用意する。

- 依存パッケージを含むベースイメージを作り、`--base-image <image>:<tag> --allow-mutable-tag` で指定する。レジストリへの登録は不要。Node は、ベースイメージの `/app` にある `node_modules` も読み込む。
- ソースツリーに含める。Node のサーバーは1ファイルにバンドルする。Python のサーバーは、イメージと同じ Python のバージョンとプラットフォームで `pip install --target <ソースディレクトリ> -r requirements.txt` を実行する。

### 4.7 `plan` — 起動前診断

起動が*実際に*何を行うか（対象の識別情報・ポリシーバインド・制御計画・前提条件チェック）を、**何も起動せずに**算出する。`plan` はワークロードを spawn せず、live discovery も実行せず、イメージを pull せず、ホスト・エンジン・デーモンの設定も変更しない。不足している前提は `blocked` 結果となり、黙って代替されることはない。

**使用法:**

```bash
# ネイティブ対象
mcp-writ plan [OPTIONS] -- <command> [args...]

# コンテナイメージ対象（ローカルイメージの inspect のみ。pull しない）
mcp-writ plan --image <ref> [OPTIONS]
```

**オプション:**

| オプション | 短縮形 | デフォルト | 説明 |
|--------|-------|---------|-------------|
| `--policy <path>` | `-p` | *（デフォルトポリシー）* | ポリシー KDL ファイルのパス |
| `--server <name>` | | 宣言された単一サーバー | サーバーポリシーを選択 |
| `--image <ref>` | | *（なし）* | イメージモード: `<ref>` に対する `run-image` 起動を診断（ローカル inspect のみ） |
| `--engine <kind>` | `-e` | *（自動検出）* | イメージモードのコンテナエンジン: `docker`、`podman`、`buildah`、または Windows x86-64 ホストでの `wslc`（明示選択により WSL 環境チェック `wsl.*`／`wslc.*` を追加し、共有セッション VM のコンテナ substrate への起動を計画する。`apple-container` には適用されない。`hyperv` は docker のみを対象に計画する） |
| `--isolation <kind>` | | `container` | イメージモード: 計画対象とする隔離方式 — `run-image` と同じ語彙。`kata` 選択時は `kata.runtime` チェック（登録 runtime と `/dev/kvm`、`/dev/vhost-vsock` の存在）、`apple-container` 選択時は `apple.system` チェック（macOS/Apple Silicon ホスト、`container` CLI と apiserver の同一性とバージョン、`container system` 稼働、ゲストカーネルの記録）、`hyperv` 選択時は `hyperv.engine`/`hyperv.image` チェック（Windows ホスト、Windows モード dockerd、Hyper-V サービスの存在、イメージのゲストビルド ≤ ホストビルド）で診断される。未実装または利用不可の方式は通常コンテナとして計画されず `blocked` として報告される。コマンドモード: `windows-sandbox` のみ有効で（下記 `--sandbox-*` オプションと併用）、それ以外の kind を `--image` なしで指定すると `invalid` になる。`windows-sandbox` と `--image` の併用はパースできるが `blocked` として計画される — この方式はイメージバックエンドではなくコマンドペイロード経路である |
| `--sandbox-payload <dir>` / `--sandbox-state <dir>` / `--sandbox-runtime <dir>` | | *(なし)* | Windows Sandbox コマンドモード専用 — ペイロードディレクトリ、セッションごとの状態ディレクトリ、対応する runner + relay を置くディレクトリ（`run` の同名フラグと同じ意味）。いずれも `--isolation windows-sandbox` が必須 |
| `--windows-mechanism <kind>` | | `appcontainer` | ネイティブのコマンドモード plan 専用: 計画対象の Windows 機構を選択する。`psec` は `windows.mechanism` チェックで実際の capability probe を実行し、非対応ホストは AppContainer として計画されず `blocked` を返す。`--image`（コンテナ／VM substrate）との併用は拒否 |
| `--linux-mechanism <kind>` | | `auto` | ネイティブのコマンドモード plan 専用: `auto`/`namespaced`/`native`。起動と同じ選択ロジックと capability probe を実行し、結果を `plan.mechanism`（`requested`/`selected`/`reason`/`missing`/`violations`/`probe`）に記録する。ポリシーを満たせない経路は `blocked` を返す。`missing` は失敗した probe 段階の id を名指す — 例: `/proc` がマスクされたホスト（コンテナ・入れ子 userns）では namespaced 経路が起動時に行う再マウントが拒否されるため `proc_mount`。`workload_masked:<root>` トークン（`workload_masked:/run`、`workload_masked:/tmp`）は probe 段階ではなく、ワークロードのパスが init の覆う木の下にあることを示す |
| `--dns-upstream <ip>` | | *(`/etc/resolv.conf` で到達可能な先頭のネームサーバー)* | ネイティブのコマンドモード plan 専用: namespaced 経路の内蔵 DNS ゲートが転送する upstream — `plan.mechanism.dns_upstream` に記録 |
| `--allow-mutable-tag` | | off | イメージモード: `@sha256:<digest>` の代わりにタグを許可 |
| `--runner-binary <path>` | | *（自動検出）* | イメージモード: 計画対象の起動で評価するホスト側 `mcp-secure-runner`。`run-image` と同じ解決・認証規則を使い、イメージ内のランナーバイトがこれを満たすことはない |
| `--report <path>` | | *（stdout）* | JSON 結果を stdout ではなく `<path>` に書き出す |

**結果と終了コード:**

| `status` | 終了コード | 意味 |
|----------|------|---------|
| `ready` | 0 | 制御計画を算出でき、検査した必須前提をすべて満たす。*予定*でありまだ観測ではない — 実際の制御適用は `run`/`run-image` でのみ観測される |
| `blocked` | 1 | 前提の不足・非対応・確認不能。例: ポリシーファイルが存在しない、`PATH` 上でコマンドを解決できない、サンドボックスのルールセット構築失敗、利用可能なコンテナエンジンがない、イメージがダイジェスト固定でない／ローカルに無い |
| `invalid` | 2 | CLI 入力またはポリシーの構文・意味が不正。例: 対象未指定、`--image` と `--` コマンドの併用、KDL が読めない、`--server` 名がバインドできない |
| `error` | 1 | 診断処理または結果の保存自体の失敗。例: `--report` が書き込めない出力先を指す |

機械可読な結果は 1 つの JSON オブジェクト（`schema_version: "1"`）で、`status`、`reason`（`ready` 以外では `{code, detail}`）、`target`、`policy` 識別情報、チェック単位の `pass`/`warn`/`fail`/`skipped` と詳細・修復手順を持つ `checks` 配列、トップレベルの `remediation` 手順、および算出できた場合の `plan`（`controls`、`grants`、`tools`、`limitations`）を含む。`warnings` 配列にはポリシーロード時の所見が `{kind, file, line, message}` で入る — 継承項目を捨てた置換（`kind` `"replaced"`）やスキーマ緩和の注記（`kind` `"schema"`）を含み、起動時に stderr に出るものと同じ所見である。`--report` なしでは **stdout** に出る — `plan` は stdout を専有し、MCP トラフィックは通過しない。人向けの要約と修復手順は **stderr** に出る。`--report` 指定時は JSON はファイルへ行き stdout は空。書き込み失敗はそれ自体が `error` 結果となり、フォールバックの機械可読チャネルとして **stdout** に出る。安定した `reason.code` の値は `invalid_input`、`policy_not_found`、`policy_invalid`、`policy_bind_failed`、`command_not_found`、`sandbox_plan_failed`、`engine_not_found`、`image_not_pinned`、`image_not_available`、`runner_missing`、`digest_mismatch`、`report_write_failed`、`remote_daemon`、`unsupported_guest_os`、`runner_incapable`、`isolation_unsupported`。

**例:**

```bash
# このホストは起動の前提条件を満たすか？
mcp-writ plan --policy policy.kdl -- node my-mcp-server.js

# デーモンに触れずにコンテナ起動を診断
mcp-writ plan --engine docker --image my-server-secured@sha256:<digest> --policy policy.kdl

# CI ゲート用に結果を保存
mcp-writ plan --report ./plan.json --policy policy.kdl -- node my-mcp-server.js
```

`plan` と `--dry-run` は別物である: `plan` は何も起動せず「この起動は成立するか」を答える。`--dry-run` は*実行*モードであり、実サーバーをサンドボックスなしで spawn し、`tools/call` 違反を `observed` として転送する。クライアント設定前には `plan` を、OS サンドボックスなしで実サーバーの挙動が必要なときは `--dry-run` を使う。

3 OS いずれのホストでも `plan` はサンドボックス層が*構築する*ものを報告する: Linux の Landlock＋seccomp ルールセット、macOS の SBPL プロファイル、Windows の AppContainer 許可 intent。加えて環境変数許可リスト、`MCP_WRIT_SKIP_SANDBOX`、`MCP_WRIT_FAIL_ON`（起動が監査記録に残す解決済みダイヤル — `none`/`critical` は warn、不正値は fail）、監査ログ要件、ハッシュピン状況を `warn`/`fail` チェックと修復手順付きで示す。実行不能なチェック（例: エンジン不在時のイメージ inspect）は `skipped` となり、暗黙に `pass` にはしない。イメージモードではさらに、エンジンのローカリティ（`DOCKER_HOST`／`CONTAINER_HOST` のリモート endpoint は bind mount が届かないため warn）、イメージ OS、ホストランナー解決（`runner.host` — ホスト認証済みランナーが無いまたは不正なら `fail` で、イメージ内バイトがこれを満たすことはない）、ホスト側バイトから走査したランナー能力（`runner.caps` — `guest-report-1` と `guest-report-auth-1` のどちらかが欠ければ `--report` は使えず warn）を診断する。イメージの `MCP_WRIT_RUNNER_CAPS` env は診断用メタデータにすぎず、ランナー権威としては消費されない。監査ログのチェックは `fail` ではなく `warn` である: `logging.fail_closed`（ポリシーのデフォルト）は `run` に `--audit-log <path>` を要求する。`run-image` では `--report` が起動専用の監査証拠 mount を自動的に用意し、`--report` のない起動だけがゲストのファイルシンク用に `--log-dir <dir>` を必要とする。これらは `plan` では検証できない実行時フラグなので、`ready` を阻害せず修復手順つきの警告として報告する。

すべての `plan` 結果は診断したホストを記録する: `host.os` はどの OS でも os/arch を記録し、Windows では CurrentVersion キーへの1回の制限付き `reg query` から edition・表示版・`build.UBR` を追加する。Windows 以外のホストではコンパイル時の値だけを記録し、Windows ツールは一切起動しない。Windows／WSL の診断は 3 つの証拠段階を区別し、どれも他の段階へ昇格させない: 信頼できるパスに解決される CLI が存在することは*存在*であり、`wsl --version`／`wsl -l -v`／`wslc --version` の応答は*版の事実*であり（WSL 3.x の製品版と distro の WSL-1/2 方式は別の事実であり別チェックで報告される）、*runtime 契約* — WSLC session の起動が証明するもの — は `plan` が決して実行しないため、推測ではなく理由つきの `skipped` として報告される。これらの probe はすべて読み取り専用で、時間・出力量を制限される: `plan` は `wsl --update` を実行せず、Windows 機能を有効化せず、distro／VM／session を起動せず、イメージを pull せず、昇格もしない。`--engine wslc`（既定の `container` 隔離時 — 他の隔離方式は固有のエンジン契約を持つため、そこでは WSL 証拠は出力しない）は `wsl.cli`（存在）、`wsl.product`（製品版＋同梱ゲストカーネル、WSL Containers の下限 WSL ≥ 2.9.3 と照合）、`wsl.distro`（登録 distro と各方式）、`wslc.cli`（解決されたバイナリのパス — `C:\Program Files\WSL\wslc.exe` または `MCP_WRIT_WSLC_EXE`。PATH は参照しない — と *検証済み* の版行。認識できない書式の出力は版へ解釈せず未確認として記録する。`container.exe` エイリアスは Apple のドライバ名なので WSLC とは意図的に扱わない）、`wslc.runtime`（常に `skipped` — 未確認）を出力する。UTF-16 と日本語／英語の出力はともに受理し、未知の書式の応答は版へ解釈せず未確認として記録する。`--isolation windows-sandbox` は `wsb.store` を追加する — `isolation.backend` の前提が検証する `wsb.exe` クライアント文字列とは別の、Windows Sandbox の *Store パッケージ*版（`Get-AppxPackage`）。ネイティブ plan は WSL を要求しない: 選択した対象が要求しない限り `wsl.exe` の probe は実行されない。

### 4.8 起動レポートと plan レポート

`run --report`、`run-image --report`、`plan --report` は同一スキーマ族の機械可読 JSON レポートを出す（`schema_version` — 現在は起動レポートが `"2"`、計画レポートが `"1"`）。互換性はスキーマ版で扱う: 同一バージョン内ではフィールド追加があり得るため、読み手は未知フィールドを許容すること。`schema_version` の繰り上げは破壊的な形状変更を意味し、[移行ガイド](archive/migration.ja.md)に記録する。

起動レポートの構成:

| フィールド | 内容 |
|---|---|
| `schema_version` | `"2"` |
| `launch_id` | UUIDv7 — その起動の監査イベント（`correlation_id`）に同じ値が入るため、レポート↔監査の結合が一発で引ける |
| `created_at` | UTC ISO-8601（ミリ秒） |
| `target` | `host_os`、`substrate_os`、`workload_os`、`workload_arch`、`substrate`、`engine` |
| `policy` | バインドされたポリシー `{id, version, hash}` または `null` |
| `dry_run` | サンドボックスなし実行かどうか |
| `allow_replaceable_paths` | `MCP_WRIT_ALLOW_REPLACEABLE_PATHS` opt-out — 認可パス・ポリシー/`@file` ソース・entrypoint スクリプト・監査シンク・レポート出力先に対する置換可能祖先／信頼ソース検査を放棄するもの — がその起動で有効だったか。`true` を書けるのはネイティブ `run` のレポートのみ: `run-image`／ゲストのレポートは、ホスト側の検査が変数を尊重していても無条件に `false` を書くため、そこでの `false` は opt-out 不使用の証明にならない。`server.connected` 監査レコードにも `allow_replaceable_paths=true` トークンとして記録される — これもネイティブ `run` のみで、`run-image` の同レコードは opt-out 名を除去した後のゲストが発行する |
| `plan` | 制御計画: `controls`（`os`/`rpc`/`launch` 層と `state`・`reason`）、`grants`、`tools`、`limitations`、`egress_layers`（アウトバウンドルールの名前層/IP層対応表 — 評価できるポリシーがない場合は `null`） |
| `observations` | コントロール単位の観測 `state`（`verified`/`partially_applied`/`skipped`/`unknown`/`failed` 等）と `basis`・`phase` |
| `code_identity` | 起動のハッシュ pin が固定した範囲: `kind`（`native_file` / `interpreted_script` / `launcher_or_module` / `inline_eval` / `image_digest` / `image_tag`）、解決済みの `resolved` 実行ファイルまたはイメージ参照、`pins`（エントリごとの `type`・`target`・`hash`・`role`・`checks`）、`pinned` / `mutable` の範囲注記。起動パイプラインが走らなかった場合（起動前の CLI/ポリシー失敗）は `null` |
| `result` | 最終結果 `{status, detail, exit_code}` — `running`、`exited`、`failed`、`interrupted` |
| `workers` | `policy version=4` では、サーバーのツールを動かすプロセスごとに1件。バージョン 1〜3 では空: `name`、`control`（ツール呼び出し以外の要求に応答し、自分の `tools` も実行するプロセス。上の `plan` と `observations` はこのプロセスのもの）、`tools`、`status`（`running`・`exited`・`failed`。ツールが一度も呼ばれなければ `not_started`。制御ワーカーはセッションと同時に起動するので、呼び出しの前から `running`）、`detail`、`exit_code`、`enforcement`（そのプロセスの `backend`・`plan`・`observations`。制御ワーカーと、起動していないものは `null`）。セッションの実行中、ファイルにあるのは開始時の状態で、後から起動したプロセスも、セッションが終わるまで `not_started` のままになる。コンテナや VM での起動では、ホストのレポートの `workers` は空で、`plan` と `observations` はホストのもの。プロセスはゲストのレポート（`guest.report`）に載る。[`policy version=4`](policy-authoring.ja.md#policy-version4--ワーカーごとの権限先行版) を参照 |
| `isolation` | `run-image` 起動の隔離レコード: `configured`（要求された方式、`--isolation` 由来）、`verified`（バックエンドが実際に適用を確認した方式 — 確認前に拒否された起動では `null`）、`unit`（境界の粒度 — `container` または `vm`）、`unit_id`（基盤が割り当てた単位識別子、例: コンテナ ID）、`detail`。隔離バックエンドが介在しない場合（ネイティブ `run`）は `null` |

`code_identity` 内の各 pin の `checks` は、そのチェックが実行され通過した時点を起動順に列挙する: `initial`（束縛前に設定ターゲットをハッシュ）、`bind_path` + `bind_content`（ワークロード束縛時のパス一致と保持 pin の内容証明）、`pre_spawn_path` + `pre_spawn_content`（spawn 直前の同一チェック再実行）、`image_inspect`（inspect 時にイメージ manifest ダイジェストが一致）。リストにない時点は未実行または未通過であり、失敗は `result` と `launch.identity` 観測が示す。`role` はエントリ種別を正確に区別する: `exec_image`（`binary-hash`）と `payload_file`（`entrypoint-hash`）は起動プロセスを束縛する。`dependency_list`（`lockfile-hash`）はマニフェストファイル自身の内容を検証するだけでプロセスは束縛しない。`image_manifest`（`docker-manifest-hash`）はイメージダイジェストを pin する。`pinned` / `mutable` の注記は残存範囲を記録する: ワークロードが後から名前で開くファイルは依然としてライブに解決される（pin が担保するのは exec されたスナップショットであり、後続の open ではない）、実行時にロードされるコード（import・preload・プラグイン・ダウンロード）、ランチャーやモジュール解決が選ぶペイロード、`#!` 行が選ぶインタプリタ、コンテナ起動ではマウント・書き込み層・ゲストカーネル・エンジン。なお `pinned` は設定された pin が*意図する*範囲の記述であり、検証成功を意味しない — 束縛前または束縛時に拒否された起動でも意図範囲は記録される。実際に通過したかは各 pin の `checks` と `result`、`launch.identity` 観測を見ること。

セッション開始前に失敗した起動（コマンド解決・ハッシュ検証・ワークロードバインド・サンドボックス/spawn）でも、`result.status: "failed"` と元になった計画を持つレポートが書き出される — 起動失敗が空の成功レポートになることはない。さらに早い段階の失敗（CLI 検証・ポリシーの load/bind・`fail_closed` 時の `--audit-log` 要件）でも、事前に truncate された空ファイルを残さず、最小限の `failed` レポート（空の計画と `result.detail` の失敗段階）を書き出す。`run-image` のレポートはホスト側（コンテナ起動計画とホスト観測）を対象とする。ホスト認証済みランナーが `guest-report-1` と `guest-report-auth-1` の両方の能力を持つ場合、ゲスト内ランナーが `/run/mcp-secure/report/report.json`（`MCP_WRIT_REPORT_OUT` で指される専用領域）へ書き出す LaunchReport を検証して `guest` フィールドに添付する。transport 検証では、形式とサイズ、起動 ID の一致、ランナー版と能力集合の完全一致、マウントしたホスト認証済みランナーバイトに対する SHA-256 の一致を検査する。さらにランナーは、最終メンバとして `integrity` オブジェクトを追加し、その直前までの compact なレポートバイト列に対する HMAC-SHA256 を入れなければならない。鍵は起動ごとにホストで採番され、専用レポート受け渡しディレクトリ内の one-shot `report.key` ファイルだけで渡される。ランナーはワークロードプロセスを作る前にそれを読み取って削除し、鍵はランナー環境変数にもレポートにも書かれない。従来の `MCP_WRIT_REPORT_KEY` 環境変数チャネルはクリア対象として残るだけで、鍵ソースとしては受理されない。MAC の欠落・不正形式・不一致は invalid である。レポートの欠落や不一致は `guest.state: "missing"` / `"invalid"` にして成功扱いにしない。ホスト側で走査したランナー版・能力・ダイジェストは `guest.runner` に記録される。イメージの `MCP_WRIT_RUNNER_CAPS` env がこの identity を供給することはない。ゲスト自身の宣言は添付レポート内の `guest.report.guest_runner` にある — トップレベルの `guest_runner` はホストのレポートでは常に `null` であり、これはゲスト側ライター専用の宣言欄なので混同しないこと。

認証済みレポートは、次にゲスト監査 JSONL ストリームと照合される。`--log-dir` が無い場合、`run-image` は起動専用の監査証拠ディレクトリを `/var/log/mcp-secure` にマウントする。オペレーター指定の `--log-dir` がある場合は共有 append ログのままで、整形式であってもこの起動の correlation id を持たないレコードは bracket 構成から除外する。検証は、その起動についてちょうど 1 組の guard start/stop、整合し順序の正しい session/server bracket、ポリシー identity とランナー `guard_version` の一致、レポート result に対する終端 `status`/`exit_code` の一致、drop された監査レコードがなく writer 障害もないこと、およびレポートの plan/observations と一致する構造化 `enforcement` ダイジェストを要求する。切り詰め・順序入れ替え・混入・損失・不整合のあるストリームは handoff を `invalid` にし、起動を失敗させる。ランナーはまた、ワークロードの write grant がレポートチャネルまたは監査シンクと重なる場合、ワークロード spawn 前に拒否する — ポリシーが証拠の直接置換を誤って許可することを防ぐ。

これらの検査は整合性と transport integrity の証拠であって、ホスト独立の attestation ではない。どちらの成果物もゲスト自身が報告したものであり、十分に侵害されたゲストランナーは原理上、整合する両者を偽造できる。したがってゲスト由来の情報はホスト独立の証明に格上げせず、ホストが検証した enforcement として `observations` に混入させない。ゲスト側監査イベントは `MCP_WRIT_LAUNCH_ID` 経由でホストの `launch_id` を引き継ぐ。

**レポート出力の規則:**

- レポート JSON は MCP の stdout チャネルへ**絶対に**書き出さない — stdout は JSON-RPC のみ。人向け要約（`launch report (exited) written to …`、`plan: blocked — …`）は stderr へ出る。（`plan` は例外: stdout を結果 JSON が専有し、`--report` 書き込み失敗時は `error` 結果が stdout へフォールバックする。）
- `--report <path>` は出力先を置き換える — 起動ごとに前回のレポートを上書きし、ファイルは常に直近の起動を記述する。セッション中は段階的に更新され、最後に `result` が確定する。
- 出力先はワークロード起動**前**に検証される（事前に作成・truncate）。開けないパスは起動失敗（終了コード 1）となり、サーバーは spawn されない。
- レポートが書けない場合は実行を失敗させる: 明示的に要求されたレポートが保存できずに成功終了することはない。
- レポートは制御の intent・観測状態・理由を記録する — 秘密のコマンド引数・環境変数値・応答本文を無条件に保存しない。

`plan` が出すのは起動レポートではなく*結果*スキーマ（status/reason/checks/remediation と算出済み計画）である: 何も起動していないので `launch_id` も `observations` も無い。

`launch.env` 制御は環境契約の診断も兼ねる: `defaults.environment` が子を `allow` リストへ制限する場合、その reason は親環境に実在した列挙名の数、親に存在しなかった列挙名（`missing`）、単一の絶対パスと読める値を持ちそのパスが実在しない名前（`path missing`）を示す。診断は名前のみで — 名リストはパーセントエンコード（通常名はそのまま）され、変数の値は plan・レポート・監査 details・stderr のいずれにも入らない。またこれは起動時の状態の記録であり拒否ではない — 親に存在しない許可名は子でも未設定のままで、起動は続行される。同じスナップショットは起動レポートの `launch.env` 観測、`server.connected` 監査レコードの `env_missing=` / `env_path_missing=` 名リスト、および stderr の警告（ギャップ種別ごとに 1 行、すべての起動経路で出力）に現れる。欠落変数で起動を拒否する専用スイッチは無い — 厳格運用が必要なら CI で `plan` の `launch.env` reason を検査すること。

### 4.9 `dns-gate` — ポリシー評価 DNS リゾルバ

`dns-gate` は、名前解決の時点でポリシーの名前層を評価する単体の DNS リゾルバを起動する。ワークロードのリゾルバをこのゲートへ向ければ、`defaults.network` が許可する名前だけが解決され、拒否された名前はすべて記録される。これは隔離方式ではなく**コンポーネント**である — ワークロードのリゾルバ設定を自動で書き換える経路はなく、ワークロード（あるいは netns の `resolv.conf`）をゲートへ向けるのは運用・統合側の仕事である。

**使い方:**

```bash
mcp-writ dns-gate --policy <path> --upstream <ip>[:port] [OPTIONS]
```

**オプション:**

| オプション | 短縮 | 既定 | 説明 |
|-----------|------|------|------|
| `--policy <path>` | `-p` | *（必須）* | ポリシー KDL のパス — ゲートの唯一の仕事はポリシーの名前層を強制することなので、ポリシー無しのゲートは制限のないリゾルバになる |
| `--upstream <ip>[:port]` | | *（必須）* | 許可された名前の転送先リゾルバ。**IP リテラルのみ**（`ADDR`、`ADDR:PORT`、`[v6]`、`[v6]:PORT`）— ホスト名はゲート自身で解決する必要があり再帰になるため受理しない |
| `--listen <ip>[:port]` | | `127.0.0.1:1053` | UDP と TCP（RFC 7766 フレーミング）の両方の listen アドレス |
| `--server <name>` | | *（単一の宣言サーバー）* | 複数サーバーのポリシーからバインドするサーバー識別 |
| `--refuse-rcode <rcode>` | | `refused` | ポリシーで拒否された名前へ返す RCODE: `nxdomain` または `refused` |
| `--allowlist-export <path>` | | *（なし）* | 動的 IP 許可リストのスナップショットを登録バッチごとに書き出す — 別プロセスの IP 層 consumer（netns プロキシ、supervisor）が読むファイル契約。起動時の publication は同期かつ fail-closed（前任のスナップショットを上書きできない gate は起動を拒否）。バッチ駆動の書き出しは coalesce するワーカーが担当し、失敗した generation は捨てずに bounded backoff で再送する |
| `--audit-log <path>` | | *（tracing シンク）* | 監査 JSONL の出力先。`logging.fail_closed` が true（ポリシー既定）の場合は**必須** — `run` と同じ契約 |
| `--audit-sync` | | off | 全監査レコードを flush + fsync（`--audit-log` が必要） |
| `--verbose` | `-v` | off | ログ詳細度を上げる |

**ポリシーの読み込みは意図的に `run` と異なる:** ゲートはポリシーの*文書*（バージョン・構造・整合性）を検証するが、ワークロード実行 OS の強制可能性は検証しない。「AppContainer は宛先別の許可リストを固定できない」のようなチェックは、ワークロードを*起動する*サンドボックスが規則を表現できるかを問うものであり、ゲートは何も起動せず、それ自身が名前層の強制機構である。そのため Windows で `run` が拒否する `host=` 許可リストでも `dns-gate` はそのホストで読み込める。実際にワークロードを起動する側が、実ターゲットで改めて検証する。

**ポリシープロビナンス:** ゲートはワークロードを spawn しないが、ポリシーは依然としてその enforcement authority である。サーバー選択へ bind した後、listener を開始する前に、`MCP_WRIT_POLICY_APPROVAL_SHA256` がレビュー済みの `.policy.document_hash` と一致するか、[セキュリティモデル](#2-セキュリティモデル)に記載する root／管理者制御下のポリシーストアが必要である。malformed・不一致のダイジェストは fail-closed で拒否され、従来互換のダウングレードは `MCP_WRIT_ALLOW_REPLACEABLE_PATHS=1` のみである。

**クエリごとの動作:**

1. question をデコードする。不正なパケットは `FORMERR`/`NOTIMP`（応答すべきヘッダが無い場合は drop）、`IN` 以外のクラスには設定された拒否 RCODE を返す。
2. クエリ名を Auditor が引数ホストに適用するのと同じパイプライン（UTS-46/IDNA + URL 文法への畳み込み）で正規化し、共有の `host_matches` 規則で `allow host=` / `deny host=` を評価する — ワイルドカードと deny 優先の意味論は同一。IP リテラルのクエリ名は追加で `allow cidr=`/`deny cidr=` に照合される。allow 規則を持たない `deny_all_others` 姿勢（`deny host="*"` 単独・空の `network` ブロック・`network` ブロック自体が無い場合）では全ての名前を拒否する — ゲートは名前層の終端強制点なので、オープンな姿勢は `allow host="*"` のみ。
3. 拒否された名前には設定された拒否 RCODE を返し、`name`、`qtype`、`session_id`、decision（`deny-host`/`deny-cidr`/`not-allowed`）、マッチした `rule` を持つ `sandbox.network_denied` 監査レコードを emit する。
4. 許可された名前は正規化スペルで再エンコードして上流へ中継する（UDP。truncated 応答は TCP で再試行 — UDP 専用クライアントでも完全な応答が届くようゲート側がフォールバックを担う）。応答は中継前に**完全に判定される**: 完全にデコードできなかった応答、または深さ上限を超えた別名チェーンは `SERVFAIL` へ fail-closed する — 見えていないレコードが拒否済みの宛先を隠し得るため。別名チェーンの全ターゲット（CNAME と DNAME 合成名）は同じ名前ポリシーで deny 優先つきに**再評価される** — 拒否されたターゲットや `deny_all_others` 下で allow の無いターゲットはクエリを拒否する（設定された拒否 RCODE、`chain-target` を名指しする `sandbox.network_denied` レコード）。解決済みアドレスは明示的 IP 拒否（`deny cidr=`・IP リテラルの `deny host=`・`deny host="*"`）へ宛先の全スペルで照合され、一致は `resolved-addr` としてクエリを拒否する。`sandbox.network_resolved` はチェーン・応答アドレス・チェーン最小 TTL・発行 grant を記録する。
5. 完全に受理された応答のすべての A/AAAA は `name → address` の grant を**チェーン最小 TTL** で動的許可リストに登録する — 別名経由で辿り着いたアドレスは、それを供給したレコードより長生きしてはならない。grant は TTL で失効し、再解決で更新され、複数名が同一アドレスを共有できる。**保護アドレス空間**（loopback、unspecified、`0.0.0.0/8`、link-local（クラウドメタデータ `169.254.169.254` を含む）、RFC1918、CGNAT `100.64/10`、IPv6 unique-local と link-local、multicast、broadcast — および v4-mapped / NAT64 `64:ff9b::/96` / 設定済みの信頼 NAT64 prefix / 6to4 の埋め込みスペル）は名許可からは発行されない — 名規則が許可するのはホスト名であって、運用者が列挙できなかった宛先ではない。そのアドレスを許可するには明示的な `allow cidr=` か IP リテラルの `allow host=` が必要で、その場合 grant はその*アドレス*規則の proto/port 範囲を引き継ぐ。同じ判定は IP 層（`unotify`・namespaced・macOS CONNECT プロキシ）でも再適用される — DNS 由来の grant（import 済みスナップショットのものを含む）はそこでも保護宛先を許可せず、`decision=protected-endpoint` として記録される。

**上限と失敗時の約定:** ゲートはキャッシュしない（クエリごとに上流へ再解決する — 境界を設ける・ poisoning されるキャッシュ自体が存在しない）。上流とのやり取りは固定の 5 秒バジェットで打ち切る（タイムアウト/到達不能 → `SERVFAIL`）。上流応答は、累積 256 レコード、展開済み名と正規化名の合計 16 KiB、宛先観測 256 件、完全同一の重複宛先観測 8 件という累積バジェットの下でデコードする（超過 → `SERVFAIL`）。同時処理クエリは 256、ただし worst-case の decoded-state メモリバジェットから算出した上限がより低い場合はそちら（飽和時 → `REFUSED`）。TCP 接続は 64（アイドル 60 秒）、動的許可リストは 16384 の live grant に加えて、保持する grant qualifier は 16 MiB まで（容量超過は記録される拒否であって、黙って落とさない）。`logging.fail_closed` では監査シンクの死亡で*許可済み*クエリが `SERVFAIL` になる — 監査無しで解決を進めることはない — 一方で拒否名は引き続き拒否を返す（拒否に上流は不要）。正常停止は SIGINT/SIGTERM（終了コードは SIGINT で 130、SIGTERM で 143）。

**適用範囲 — 依存する前に読むこと:** ゲートが見るのは、ゲート経由で解決されるトラフィックだけである。DoH（853/443 へのリゾルバサービス直行）・ハードコードされたリゾルバ・IP リテラル接続を使うワークロードは名前層を丸ごと迂回する。それらの経路を塞ぐのは IP 層の仕事（`deny cidr=` / `cidr` の既定拒否と、存在する場合は export された許可リストを読む IP 層の強制点）。`run`/`plan` のネイティブ経路はワークロードのリゾルバをゲートへ繋がない — plan 出力は名前層を Auditor 限定として正直に報告し、ゲートによる網羅を装わない。Linux では opt-in の [`unotify-run`](#410-unotify-run--seccomp-user-notification-ip-層-poc) PoC と特権 opt-in の [`ebpf-run`](#412-ebpf-run--cgroup-ebpf-socket-addr-フック特権-opt-in) が、その export された許可リストを読む IP 層の強制点である。

### 4.10 `unotify-run` — seccomp user notification IP 層 PoC

`unotify-run` は **Linux 専用・opt-in の概念実証**（改善計画 PR-07）である。`-- <command>` を通常のサンドボックスパイプライン（`no_new_privs` → Landlock → seccomp）に加え、`connect(2)` をインターセプトする seccomp user notification フィルタの下で起動する。プロセス内 supervisor が子プロセスから接続先 `sockaddr` を読み出し、ポリシーの IP 層規則 — `allow`/`deny cidr=`、`host=` の IP リテラル、`dns-gate` の `--allowlist-export` スナップショットが供給する live grant — を評価し、許可は `sandbox.network_allowed`（`layer=ip`）を emit してから**エミュレート** — 通知時点でソケットオブジェクト自体を pin（`pidfd_getfd`）し、その同一オブジェクトに対し pin 済み sockaddr で `connect(2)` を実行し、子の syscall を再開せずその結果を返す（検査後に子がバッファを書き換えても、兄弟スレッドが fd 番号を close/dup2 で差し替えてもカーネルへ届かず、verdict の下でソケットをすり替えられない）— 拒否は `sandbox.network_denied`（`layer=ip`）を emit してから `EACCES` を返す。

**使用法:**

```bash
mcp-writ unotify-run [--policy <path>] [--server <name>] \
    [--allowlist <path>] [--audit-log <path>] [--audit-sync] \
    [--report <path>] [-v] -- <command> [args...]
```

**オプション:**

| オプション | 短縮 | 既定 | 説明 |
|-----------|------|------|------|
| `--policy <path>` | `-p` | 組込み既定 | ポリシー KDL のパス — ワークロードはネイティブに起動されるため `run` と同じくこのホストで検証される |
| `--server <name>` | | *(単一宣言サーバ)* | 複数サーバのポリシーから 1 つの識別へ束縛する |
| `--allowlist <path>` | | *(なし)* | `dns-gate --allowlist-export` スナップショットを監視し TTL スコープの動的 grant を参照する。ファイル欠落・陳腐は空の grant 集合（fail closed） |
| `--audit-log <path>` | | *(tracing シンク)* | 監査 JSONL の出力先。`logging.fail_closed` が true（ポリシー既定）のとき**必須** |
| `--audit-sync` | | off | 全レコードを flush + fsync（`--audit-log` が必要） |
| `--report <path>` | | *(なし)* | PoC レポート JSON を出力 — capability ブロック（機構・カーネル・状態）、2 層の egress 配置とルール表、固定 `limitations` リスト、supervisor カウンタ |
| `--verbose` | `-v` | off | ログ詳細度を上げる |

**動作約定:**

- 起動時にケーパビリティをプローブする（`SECCOMP_GET_NOTIF_SIZES` と、実際の fork→フィルタ→通知→`CONTINUE` ラウンドトリップ）。user notification / `CONTINUE`（Linux < 5.5）を欠くカーネルは明示的診断で拒否 — `sandbox.allow_degraded` に関係なく黙って降格しない。
- 通知フィルタは `pre_exec` 内でポリシー seccomp プログラム**より先に**装着される（インストールと fd 引き渡しに `seccomp(2)`/`sendmsg(2)` が要るため）。カーネル側の返却優先度により、ポリシーフィルタの `ERRNO` 判定は `USER_NOTIF` に勝つ — `connect` が `syscalls.allowed` に無ければ通知は発火せず、syscall 層の拒否のまま（この層では監査されない）残る。
- 拒否された connect は `EACCES` を返し、`severity: "high"`・`outcome: "failure"`・`action: "denied"` の `sandbox.network_denied` を emit する。`details` は `layer=ip`、`proto`、`dest`、`port`、`pid`、`decision`（`deny-host` / `deny-cidr` / `not-allowed` / `audit-unavailable` / `emulation-unavailable` / `unreadable-dest`）、マッチした `rule`、および `session_id` を持つ。fail-closed 監査ポリシーでは拒否レコードを応答*前*にコミット（flush + fsync）し、監査シンクが死んでいれば*許可*判定も拒否へ転じる — 実行中にシンクが死ねば監視対象の子を kill する。
- 許可された connect は `sandbox.network_allowed`（`severity: "info"`・`outcome: "success"`・`action: "allowed"`）を emit する — `details` は同じ `layer=ip`・`proto`・`dest`・`port`・`pid`・`session_id` の形に `decision` の代わりに `basis`（`allow-host` / `allow-cidr` / `allowlist-grant` / `open`）と `emu_errno`（エミュレート connect のカーネル結果、成功は `0`）を持つ。イベントは `connect` への応答前に emit されるが、レコードはバッファ書き込み（dns-gate の許可側 `sandbox.network_resolved` と同じ）で、connect ごとのコミットではない — 監査なしの許可を通さないのは上記の `is_failed` ゲートである。バッファ書き込みは永続化を意味しない: ライターが排出する前に SIGKILL を受けた場合、または監査チャネルが飽和して counted drop となった場合、イベントは監査ファイルに残らないことがある。
- `run` の起動約定をそのまま適用する — `argv[0]` は実行イメージへ解決され（`resolve_command_path`）、`defaults.environment` が子の環境ブロックを制限し、`binary-hash`/`entrypoint-hash` エントリは検証→束縛→直前再検のチェーンを通る — 不一致は spawn 前に `supply chain verification failed` で拒否される。
- 名前（IP リテラルでも `*` でもない）への `deny host=` 規則は名前層専用である — `connect` はアドレスとして到達しホスト名は届かないため、この層では機能せず、起動時警告が対象規則を列挙する（`dns-gate` が名前層の強制点）。`allow host=` の名前規則も `--allowlist` の grant 供給が無ければ発効しない — 未指定時は同様に警告を出す。
- IPv4-mapped IPv6 の宛先（`::ffff:a.b.c.d`）はカーネルがルーティングする IPv4 宛先へ畳まれ、ポリシー層の正規化と一致する。deprecated な IPv4-compatible 表記（`::a.b.c.d`）は IPv6 のまま残る — v4 ルールへ紛れ込むことはない。
- supervisor が死んだ場合もカーネル側で fail-closed となる — リスナ fd が解放されれば保留中・将来の `connect` は `ENOSYS` を返す。コマンドは監視対象のプロセスグループを追加で SIGKILL する。
- port 修飾付きの `allow` 規則は起動時に拒否する — IP 層は port を表現できず、黙って全ポートへ広げることはしない。
- 終了コードは子のものを引き継ぐ。シグナルは監視対象のプロセスグループへ転送（SIGHUP → 129、SIGINT → 130、SIGQUIT → 131、SIGTERM → 143）。ケーパビリティ・ポリシー表現不能の拒否は 2。

**固定の限界（`--report.limitations` にも出力）:** `connect(2)` のみ — `sendto`/`sendmsg` のデータグラム egress（`connect` を経由しない `MSG_FASTOPEN` による TCP 確立を含む）、io_uring の `IORING_OP_CONNECT`、非ソケット経路は範囲外。許可された INET connect はエミュレートされる — 通知時点で pin されたソケットオブジェクトに対し、検査済みの pin 済み sockaddr で `connect(2)` を代行し、子の syscall を再開せず結果を返すため、検査後に子がバッファを書き換えてもカーネルには届かず、兄弟スレッドによる fd 番号の close/dup2 でも verdict の下でソケットをすり替えられない（通知が届く*前*に fd テーブルを書き換える競走は pin が掴むオブジェクトの選択に影響し得るが、verdict と enforcement はいずれにせよその同一オブジェクトに固定される — 競走が両者を分断することはない）。`AF_INET`/`AF_INET6` 以外のファミリは IP 規則では評価しない — pin 済みソケットの `SO_DOMAIN` が INET でないと確認できた場合に限り、そのソケット上で connect をエミュレートする（非 INET の sockaddr を持つ INET ソケットや検証不能なソケットは拒否）。パス名 `AF_UNIX` への connect は拒否するため、ここでは `allow unix=` を指定しても許可されない。抽象 `AF_UNIX` への connect は、`deny host="*"` と `allow unix="*"` を併記したポリシーでない限り、サンドボックス内の listener 宛てでも拒否する。エミュレートされた（抽象）`AF_UNIX` connect では、接続先の `SO_PEERCRED` は workload ではなく supervisor の pid を報告するため、サービス側はこれで workload を識別してはならない。foreign-arch（compat）タスクは監視せず kill する。ソケットの transport は pin 済みオブジェクトへの `getsockopt(SO_PROTOCOL)` で取得し、`IPPROTO_TCP`/`IPPROTO_UDP` のみが tcp/udp に分類される（SCTP の stream ソケットは `proto=tcp` に一致しない）。その他または読み取り失敗は `proto=any` 規則にのみ一致し `other`/`unknown` と報告する。非リーダースレッドからの connect は `pidfd_open` の `PIDFD_THREAD`（Linux ≥ 6.9）を必要とし、古いカーネルではエミュレートせず `EACCES` で応答する。supervisor の死亡は上記の通り fail-closed。

`unotify-run` は通常の `run` 経路を変更しない — `plan` は引き続き Linux の IP 層を Auditor 限定として報告し、supervisor 機構はこのコマンドの `--report` 出力にのみ現れる。

### 4.11 `namespaced-run` — 名前空間 + TUN TCP/UDP プロキシ PoC

`namespaced-run` は **Linux 専用・opt-in の概念実証**（改善計画 PR-09）である。`-- <command>` を、**ホスト capability なし**に作成した user・network・mount・pid の各名前空間の内側で起動する。子 netns には loopback と TUN デバイス（default route の行き先）だけがあり、全 IP パケットはホスト側のプロセス内ユーザ空間プロキシへ届く — 制御外のネイティブ egress は存在しない。プロキシは TCP を smoltcp スタックへ DNAT し、宛先ごとに（静的 CIDR・`host=` IP リテラル・`proto`/`port` 修飾・TTL スコープの動的 DNS grant を）判定してから自身のソケットで中継する。UDP はデータグラム毎に実宛先を再評価し、port 53 の問い合わせは内蔵 `dns-gate` コアが応答する — grant は応答を子へ返す**前に**インストールされる。拒否フローは `sandbox.network_denied`（`layer=ip`、`proto`、`dest`、`port`、`decision`）、拒否名は同イベントの `layer=name` として emit される。

**使用法:**

```bash
mcp-writ namespaced-run --policy <path> --upstream <ip> \
    [--server <name>] [--audit-log <path>] [--audit-sync] \
    [--report <path>] [-v] -- <command> [args...]
```

**オプション:** `unotify-run` と同じ契約に加え `--upstream <ip>`（必須）— 内蔵ゲートが許可済みクエリを転送する上流リゾルバ。`--allowlist` は存在しない — grant は捕捉した DNS 応答そのものからプロセス内で生成される。

**動作契約:**

- ケーパビリティ検査は起動前に**実操作**で行う — 使い捨ての grandchild が名前空間を unshare し、init 親が `uid_map`/`gid_map` を書き込み（WSL2 では自己書き込みは `EPERM`）、TUN 作成・loopback 起動・default route 設定まで実行する。加えて、init が新しい pid 名前空間の内側から行う `/proc` 再マウントも試みる — `/proc` が一部マスクされたコンテナや入れ子のユーザー名前空間では、全名前空間段階が通っても `EPERM` で拒否されるため、その環境制約は起動時の `ERR proc-mount errno=1` ではなく起動前に `missing: proc_mount` として測定される。いずれかの失敗は stage 名つきで起動拒否となり、ホスト状態を一切変更しない。
- mount 名前空間内では: mount 伝播を `MS_PRIVATE` 化し、プロキシのゲートウェイを指す tmpfs 上の `resolv.conf` を `/etc/resolv.conf` へ bind mount し（ホスト側は無変更）、`/run` に私有 tmpfs を被せてホストの `AF_UNIX` ソケット（dbus・docker.sock 等の生きた daemon 代理）を解決不能にし、workload が pid 名前空間の pid 1 になった時点で私有 `/proc` を mount する — supervisor は観測もシグナル送信も不可能。この新しい procfs はレビューで承認されたホスト側ツリーとは別オブジェクトであり、承認はパスではなくレビュー済みオブジェクトを認証するため、`/proc` 配下にルートを持つファイルシステム grant は namespaced 起動へ持ち越せない。selection はこの種のスペルを事前に dead policy としてスクリーニングし（`/run` `/tmp` 配下の masked-tree grant と同じ面）、`auto` では native がポリシーを満たせばフォールバックし、明示的な `namespaced` では grant を名指しして拒否する。字句スクリーニングでは見えないスペル（置き換えられたツリーへの symlink や mount 跨ぎ）には、init の grant コミットメント検査が fail-closed のバックストップとして残り、代替マウントを承認済みオブジェクトの代わりと見なすことはない。
- TUN fd はハンドシェイク socketpair の `SCM_RIGHTS` で親へ渡り、workload は stdio だけを保持する（セットアップ fd は exec 前に scrub）。IPv6 は PR-26a でデュアルスタック化 — v6 TCP/UDP は IPv4 と同じ TUN・プロキシ・評価器の経路を通り、プロキシが検査できない v6 要素（拡張ヘッダチェーン・断片・ICMPv6・非 TCP/UDP）は引き続きカウント付きで drop。断片化・不正パケット・非 TCP/UDP プロトコルもカウント付きで drop。
- Landlock + seccomp + `no_new_privs` は名前空間内でもそのまま適用される — 緩和されるのは seccomp の socket family 絞り込みだけで（どんなソケットも行き先は TUN 止まり）、Landlock の `ConnectTcp` port 規則は TCP を許可する全ルールが port 修飾済みの場合に限り維持される — 黙って全宛先へ広げることはしない。
- `PR_SET_PDEATHSIG` の連鎖（supervisor → init → namespaced init → pidns init）が親プロセス死亡時にサブツリー全体を破棄し、TUN fd の close で全 egress が止まる — 構造上の fail-closed。終了コードとシグナルは `run` と同じく伝播する。
- `--report` の JSON は `capability` ブロック（名前空間ごとの真偽値・kernel release）、`child_sandbox` の状態、プロトコル別 `data_plane`、`proto`/`port` 列を持つ `egress_layers` ルール表、live な `proxy_stats`、固定の `limitations` リストを保持する。

**固定の限界**は `--report.limitations` に出力され、[validation/linux-namespaced-proxy.md](validation/linux-namespaced-proxy.md) にも記録される: IPv6 はデュアルスタック（PR-26a）で、検査不能な v6 要素（拡張ヘッダ・断片・ICMPv6・非 TCP/UDP）とホストが dial できない v6 宛先は fail-closed のまま・断片再構成なし・TCP は accept 時判定で UDP はデータグラム毎・暗号化 DNS（DoT/DoH）は名前層を迂回するが IP/CIDR 規則は有効・`/run` 以外のホスト `AF_UNIX` パスは fs ポリシー依存・保護空間アドレス（RFC1918/LAN・ULA・リンクローカル・CGNAT・マルチキャスト）へのリテラル allow は*ホスト側*の dial を許可し、それらのホスト側サービスへ到達可能になる。loopback/unspecified の綴り（`127.0.0.1`/`::1`、`0.0.0.0`/`::`）は netns 自身の loopback に留まり、workload が自力で egress0 へ送出できる場合（netns 内 root の経路・生パケット制御）に限りプロキシへ届く — ただし unspecified の綴りはプロキシに届いても dial されない（`connect` が `::`→`::1`・`0.0.0.0`→`127.0.0.1` に書き換えるため、verdict が指していないサービスへの到達を backend が fail-closed で拒否する）・QUIC に特別扱いは不要（UDP 宛先制御は一様）・ユーザ空間スタック自体が境界の一部。

**製品経路（PR-16）。** 同じスタックが `run`/`plan` の製品化済み Linux egress 機構でもある — `namespaced-run` は独立した opt-in PoC コマンドとして残り、`run --linux-mechanism` が起動経路を選択する:

| 指定 | 結果 |
|---|---|
| `auto`（既定）、namespaced が利用可能かつポリシーを満たせる | namespaced 経路 — TCP/UDP の宛先 IP・ポートと DNS 名をプロキシで強制 |
| `auto`、namespaced が利用不可・充足不能、native が要求を満たす | native Landlock+seccomp 経路を選択し、理由と適用範囲を記録 |
| `auto`、どちらも満たせない | 起動拒否 — 要求を黙って落とさない |
| `namespaced`、利用不可または充足不能 | 起動拒否 — native へは決してフォールバックしない |
| `native`、満たせない要求がある | 起動拒否 |

利用不可にはホスト単位ではなくワークロード単位のものもある: namespaced の init は `/run` — resolv.conf リダイレクトが bind 元を必要とするときは `/tmp` も — を私的 tmpfs で覆うため、解決済み実行ファイル・第 1 ペイロード引数・pin 済み entrypoint がこれらの木の下にあると名前空間内では見えない。選択はこれらのパスを起動前に検査する: `auto` はその経路を*このワークロードでは*利用不可とみなして `missing` に `workload_masked:<root>` を記録し（理由がマスクされたパスを名指す）、`namespaced` 明示指定は対象を名指して拒否する — いずれにしても起動が init の `ERR exec errno=2` に到達することはない。

選択は起動時の決定であり、レポートはそれを正直に保持する: `plan`・`--report` の `plan.mechanism` と JSONL 監査の `target.native_linux_mechanism`/`sandbox_mechanism` はすべて同一の判定由来で、`requested`・`selected`・`reason`・`missing`（失敗した probe 段階）・`violations`（選択経路が表現できない要求）・`dns_upstream`・生の `probe` フラグを、稼働中は PoC レポートと同じ `sandbox_applied`・`proxy_lost`・`stats` カウンタを載せる。稼働中にプロキシ・内蔵 DNS ゲート・監査シンクを失った場合は、無防備なままにせずワークロードを停止する。失敗した namespaced 起動が native として再試行されることもない。UDP は引き続き明示であり、従来の TCP のみの allow はどちらの経路でも UDP を許可せず、UDP allow は namespaced 経路だけが満たせる必須要求となる。

既知の限界は PoC からそのまま引き継がれ、同じように開示される: 検査不能な IPv6 要素は引き続き drop（拡張ヘッダチェーン・断片・ICMPv6・非 TCP/UDP — `dropped_v6_ext` と共有 drop カウンタに計上）、ホストが経路を持たない v6 宛先は当該フローのみ拒否、保護空間リテラル allow はホスト側 dial を許可する — RFC1918/LAN・ULA・リンクローカル・CGNAT・マルチキャストの宛先はホスト側サービスとして到達可能になるが、loopback/unspecified の綴りは workload が自力で TUN へ送出しない限り netns 内に留まる、共有 IP 応答の曖昧性、[残存リスク](#83-egress-宛先制御の残存リスク) に列挙する DoH/DoT とリゾルバ迂回の範囲。

**選択導入前の `run` からの移行。** PR-16 以前、Linux ネイティブの `run` は常に Landlock+seccomp 経路であり、フラグも選択も存在しなかった。現在の既定は `auto` であり、対応ホストでは namespaced 経路を優先する — 同一ポリシーが以前と異なる機構で起動し得る: ワークロードからはプライベート `/tmp`・マスクされた `/run`・loopback と TUN のみ（IPv4+IPv6）に見え、宛先 IP+ポートと DNS はカーネルの一部強制ではなくプロキシで強制される。目に見える変更点:

- native が*試みるだけ*で黙って弱めていたポリシー — 代表例は deny-all 下の UDP を含む `allow`（datagram ソケット生成が一括拒否され、許可は死んだ規則だった）— は `native` 指定時は選択段階で拒否され（ゲスト内 runner が通る機構選択なしの旧経路でも同様に拒否）、`auto` では実際に強制される namespaced 経路へ回る。
- namespaced が満たせないが native が満たせるポリシー（例: マスクされる `/run` 配下への fs 許可、AF_UNIX の opt-in）は `auto` では理由を記録した上で native で起動する。一方 `--linux-mechanism namespaced` はフォールバックせず拒否する。
- どの経路も満たせないポリシー（例: ホストに経路が存在しない IPv6 宛先 — PR-26a で namespaced 経路はデュアルスタック化したため、v6 規則が死んだポリシーになるのはホストが綴った範囲へ到達できない場合に限る）は `auto` で部分強制のまま走るのではなく起動を拒否する。
- `--linux-mechanism native` は選択導入前の経路をそのまま復元する — 劣化モードではなくロールバック経路である。

**方式選択がポリシーではなくフラグである理由（決定事項）。** 機構は*ホスト*依存 — カーネル版・非特権 userns・`/dev/net/tun`・Landlock ABI — であり、ワークロードの意味論ではないため、ポータブルなポリシー事実にはなり得ない: 同一ポリシーは全ホストで同一の権限を意味し、機構はホストがそれを*どう*届けるかを答える。ポリシー側の選択子は非対応ホストで嘘になるか起動フラグの重複になる — よって `plan`/`--report` が判定（`requested`・`selected`・`violations`・`probe`）を記録し、ポリシーは成立すべき内容だけを宣言する。

### 4.12 `ebpf-run` — cgroup eBPF socket-addr フック特権 opt-in

`ebpf-run` は **Linux 専用・opt-in の特権経路**（改善計画 PR-10）である。`-- <command>` を通常のサンドボックスパイプライン（`no_new_privs` → Landlock → seccomp）に加え、**カーネル内** IP 層強制 — 子プロセスが `pre_exec` で参加する**私有 cgroup** に attach された `BPF_CGROUP_INET4_CONNECT`/`INET6_CONNECT` と `BPF_CGROUP_UDP4_SENDMSG`/`UDP6_SENDMSG` の socket-addr プログラム — の下で起動する。プログラムは `connect(2)` の宛先と、未接続 UDP ソケットへの `sendto`/`sendmsg` のデータグラム宛先を、ポリシーの IP 層射影 — `allow`/`deny cidr=` 規則、`host=` の IP リテラル、`proto`/`port` 修飾、`dns-gate --allowlist-export` スナップショット由来の live な TTL スコープ grant — に照らして判定し、拒否はカーネル内で `EPERM` を返す。ring buffer が各カーネル内拒否を drain スレッドへ運び、launch の相関で commit された `sandbox.network_denied`（`layer=ip`、`proto`、`dest`、`port`、`pid`、`decision`、`rule`、`session_id`）へ変換する。

**使用法:**

```bash
mcp-writ ebpf-run [--policy <path>] [--server <name>] \
    [--allowlist <path>] [--audit-log <path>] [--audit-sync] \
    [--report <path>] [-v] -- <command> [args...]
```

**オプション:** `unotify-run` と同じ契約 — `--policy`、`--server`、`--allowlist`（`dns-gate` の export スナップショット。grant map へ live に再同期。不存在・陳腐なファイルは空の grant 集合 — fail closed）、`--audit-log`（`logging.fail_closed` が真のとき必須）、`--audit-sync`、`--report`、`--verbose`。

**動作契約:**

- ケーパビリティは起動時に検査され、*かつ* 子プロセスが存在する前に実際のセットアップ全段を実行して確かめる（`check_support` プローブ → プログラム生成 → `Runtime::prepare`）。この経路には `CAP_BPF`/`CAP_SYS_ADMIN`、`CAP_NET_ADMIN`、書き込み可能な cgroup v2 階層、cgroup-BPF＋socket-addr フックを持つカーネルが必要。不足があれば stage 名つきで起動を拒否 — `--report` では `state: "unsupported"` — 監査付きで exit 2。**暗黙の縮退はしない**: この経路は `sandbox.allow_degraded` に関わらず `unotify` や通常パイプラインへフォールバックしない。
- 各起動は cgroup v2 ルート直下（`/sys/fs/cgroup/mcp-writ-ebpf-<pid>-<nonce>.held`）に**私有 cgroup** を作り、workload ツリーは子プロセスの `pre_exec` で `cgroup.procs` 書き込みによりそこへ移動する。無関係なプロセスは決して登録されない。正常終了時および全ての拒否・kill 経路でディレクトリは除去され、**その前に残存メンバーを kill する** — supervised 子プロセスを生き延びた `setsid` 済みデーモンや孤児ワーカーは、プログラムの detach 前に SIGKILL される（カーネルが対応すれば `cgroup.kill`、そうでなければ freeze＋pid ごとの掃討。各 kill の直前に `/proc/<pid>/cgroup` で所属を再検証し、pid 再利用による無関係プロセスへの誤 kill を防ぐ）ので、強制が生きたプロセスから黙って取り外されることはない。掃討後も名簿に残るメンバーがいればプログラムは detach されず attach のまま残る — 実行中のプロセスから強制を剥がさない。supervisor 自体が異常終了（`SIGKILL`）した場合は cgroup と attach 済みプログラムが残留し得る — 残存メンバーは、同じユーザーの次回の起動が kill して cgroup を除去するまで、カーネル側で拒否され続ける。attach にはレガシー `BPF_PROG_ATTACH` を使う（このフックでは `BPF_LINK_CREATE` がカーネルによっては拒否される）。detach と cgroup 除去でプログラムは解放される。
- 拒否された connect はカーネル内で `EPERM` に失敗し、**それでも観測される**: プログラムは拒否レコード（pid・family・プロトコル・宛先・ポート・マッチした規則 index）を ring buffer へ reserve し、drain スレッドが commit 済み `sandbox.network_denied` へ変換する — fail-closed 監査ポリシーでは drain 継続前に flush + fsync。ring buffer の飽和は判定を弱められない — カーネルは無条件に拒否する — 失われるのは監査レコードだけで、`--report.drain_stats.denied_dropped` で計数される。判定数そのものはカーネル側カウンタのスナップショット `--report.drain_stats.kernel_denied` が正確な値を持つ（drain 済みレコードと、終了時に ring 内に残った分も含む）。drain 死亡や fail-closed 監査 sink の死亡は supervised 子プロセスを kill する: 強制は続くが観測できない状態での実行は launch 契約に含まれない。
- cgroup フックが IP 層そのものであるため、この経路は **Landlock の `ConnectTcp` 処理を省く** — Landlock の `EACCES` が cgroup フックを先取りすると拒否イベントが失われるため。`BindTcp` は規則ゼロのまま handle され続けるため、TCP `bind`/`listen` は通常経路と同じく ruleset の既定で拒否される。ファイルシステム Landlock 規則と seccomp プログラムは無変更で、`defaults.network` 規則は eBPF map へ全面的に射影される。
- 動的 grant は静的規則と同じ map 評価に載る — family/プロトコル/宛先/ポートでキーされ、プログラムが `ktime_get_boot_ns`＋drain が再同期毎に更新する壁時計エポックと照合する有効期限ワードを持つ（ロード後の realtime ステップ — NTP 同期や手動の時刻変更 — は最大 ~500ms のインターバルで伝播する）。`sync_grants_once` が spawn **前**に map を投入し（drain の再同期は更新専用）、初期 grant 書き込みに失敗した起動は grant が黙って欠けたまま走ることを拒否する。各 grant map は `(addr, proto, port)` 平坦化エントリを 64 スロット保持する — 上限超過のエントリは落とされ（落とされた grant は拒否: fail-closed）、警告され、`drain_stats.grants_dropped` に計数される。
- `run` の launch 契約はそのまま適用される: `argv[0]` は exec イメージへ解決され、`defaults.environment` が子の環境を制限し、`binary-hash`/`entrypoint-hash` の pin は verify → bind → reverify チェーンを実行する。`deny host=` の名規則は名前層のみ（起動時警告で一覧化。`dns-gate` が名前層の強制点）。`--allowlist` 無しの `allow host=` 名規則も未強制として警告される。
- 生成プログラムの上限を超える規則集合は起動時に拒否される — 規則を黙って落とすことはしない。`connect` の判定は IP 層の他経路と同じく deny 優先。
- 終了コードは子のものを伝播し、シグナルは supervised プロセスグループへ転送される（SIGHUP → 129、SIGINT → 130、SIGQUIT → 131、SIGTERM → 143）。ケーパビリティ・ポリシー表現の拒否は exit 2。

**固定の限界**（`--report.limitations` にも出力される）: `connect(2)` と UDP データグラム宛先のみ — `connect` を呼ばない TCP `MSG_FASTOPEN` セットアップ、io_uring `IORING_OP_CONNECT`、接続済みソケットの `SCM_RIGHTS` による私有 cgroup への持ち込み、UDP recvmsg 経路、非ソケット経路はこの層の対象外。IPv4/IPv6 のみ（`AF_UNIX`・`AF_PACKET` 等他ファミリはフックに到達しない）。強制は cgroup スコープ — 私有 cgroup から移動されたプロセスはフックを逃れるため、`/sys/fs/cgroup` と重複する `filesystem` 書き込み許可は起動時に拒否される（外部の特権プロセスがメンバーを動かす残余は残る — cgroup ベースの方式に共通の限界）。上記の ring buffer 損失・ケーパビリティ要件。grant map の更新は seqlock で囲まれ、再同期の途中に着いた connect は破れたエントリで許可されるのではなく既定判定へ倒れる。カーネル内の有効期限時計は Linux time namespace 下ではずれ得る — `CLOCK_BOOTTIME` は namespace オフセットを含む一方 `ktime_get_boot_ns` は含まないため、grant の期限判定がそのオフセット分だけ恒常的にずれる（Docker/Kubernetes は既定で timens を使わない）。teardown は私有 cgroup 内に残った workload メンバーを SIGKILL する（supervised 子プロセスを生き延びた子孫が、強制されたまま監視なしで走り続けたり `rmdir` を塞いだりすることを防ぐ — 掃討後も名簿に残るメンバーにはプログラムを attach したままにし、生きたプロセスから強制を剥がさない）。supervisor が異常終了した場合は cgroup＋attach 済みプログラムが残留し得る — 残存メンバーは、同じユーザーの次回の起動が kill して cgroup を除去するまで、カーネル側で拒否され続ける。カーネル内の有効期限時計は秒粒度 TTL をわずかに超えて grant を生かし得る。そして**フォールバック無し** — 非対応の起動は、より弱い機構を代入せず拒否する。

`ebpf-run` は通常の `run` 経路を変更しない — `plan` は引き続き Linux の IP 層を Auditor 限定として報告し、この機構は本コマンド自身の `--report` 出力にのみ現れる（`capability.mechanism: "cgroup-ebpf"`、`hooks: "BPF_CGROUP_INET4_CONNECT+INET6_CONNECT+UDP4_SENDMSG+UDP6_SENDMSG"`、egress 層 `os: "cgroup-ebpf INET4/6_CONNECT + UDP4/6_SENDMSG"`）。

### 4.13 `macos-proxy-run` — loopback CONNECT プロキシ宛先制御

`macos-proxy-run` は **macOS 専用・opt-in の概念実証**（改善計画 PR-11）である。SBPL の remote 規則が表現できる唯一の形 — `(remote tcp "localhost:port")` — を実際の宛先制御へ変換する: workload の `sandbox-exec` プロファイルは外向き TCP connect を loopback 上の CONNECT プロキシ（ランチャープロセス内）へ限定し、プロキシが `CONNECT host:port` authority をポリシーの名前/IP 宛先規則で判定してから自分で外向きに dial する。トンネル化されたペイロードは一切検査しない — `200 Connection Established` の後はバイトをそのまま中継する。macOS 26 で実測確認済み: `(remote ip "…")` と IP リテラルの `remote tcp` 規則はプロファイルロード時に拒否される（"host must be * or localhost"）ため、ネイティブ `sandbox-exec` 経路は宛先規則を表現できない — 本経路が SBPL 上で動く唯一の宛先制御機構である。`sandbox-exec` 自体は deprecated であり、投資は意図的にこの経路に限定される。既存のネイティブ経路は無変更。

**使用法:**

```bash
mcp-writ macos-proxy-run [--policy <path>] [--server <name>] \
    [--listen <port>] [--audit-log <path>] [--audit-sync] \
    [--report <path>] [-v] -- <command> [args...]
```

**オプション:** `--policy`、`--server`、`--audit-log`（`logging.fail_closed` が真のとき必須）、`--audit-sync`、`--report`、`--verbose` — `unotify-run` と同じ契約。`--listen <port>` は loopback リスナーポートを指定する。`0`（既定）はカーネル割り当て — リスナーは常に `127.0.0.1` であり、明示ポートは再現性のある診断用途のみ。

**動作契約:**

- 子プロセスは通常の macOS spawn 経路 — 私有 `TMPDIR`、`defaults.environment` 制限、hash-pin の verify → bind → reverify、`process_group(0)` — に加えプロキシモード SBPL プロファイル下で起動する: 外向き TCP は **`localhost:<proxy-port>`**（およびポリシー宣言の `localhost:port` 規則）のみ許可され、`network-inbound`/`bind` は loopback のみに限定される。`com.apple.mDNSResponder` の Mach lookup は許可**しない**ため、サンドボックス内の `getaddrinfo` は失敗する — 名前はプロキシが判定する CONNECT authority 経由でのみ外に出られる（OS が解決した名前はポリシーが評価していない上流 DNS へ届き得る — 隠れ egress 経路）。UDP は全面拒否: CONNECT にデータグラム相当物はない。
- ランチャーは `http_proxy`/`https_proxy`/`all_proxy`（大小両表記）に `http://mcpwrit:<起動ごとのトークン>@127.0.0.1:<port>` を注入し、`no_proxy`/`NO_PROXY` を除去する。トークンが `Proxy-Authorization` の資格情報 — 資格を持たない兄弟サンドボックス内クライアントや偶発的なローカル接続はリスナーに便乗できない（`407` + `denied_auth` カウンタ）。
- プログラムがプロキシへ直接送る、暗号化しない `http://` の要求（`GET http://host/path`）は、URL の宛先を同じ規則で判定する。許可した要求は、その宛先を `Host` に書き、プロキシの資格情報を除いて送る。1つの接続で送れる要求は1つ。
- CONNECT ごとに、プロキシは authority を解析し、不正なヘッド（>8 KiB）と、`CONNECT` でも `http://` の URL への要求でもないものを拒否し、ポリシー評価**より先に** loopback/unspecified/link-local/multicast 宛先を拒否する（SSRF ガード — ホストネットワークではこれらはホストのサービスを指す）。次にホスト名宛先は名規則（`deny host=` が優先、`deny_all_others` は fail-closed）を評価し、許可された名をサンドボックス外で**絶対名として**解決し（リゾルバの検索ドメインがポリシー未判定の別名を展開しない）、IP 層 — `cidr=` 規則、IP リテラルの `host=` 規則、発行済み grant — を dial 前に評価する。IP 宛先は綴りではなく到達するエンドポイントとして判定・dial される: v4-mapped・NAT64（`64:ff9b::/96`）・設定済みの信頼 NAT64 prefix の spelling は埋め込まれた IPv4 へ展開されるため、v4 端点への `deny cidr=` を翻訳 spelling で迂回できず、翻訳 spelling 自体に書かれた `deny` も有効に働く。6to4・Teredo の spelling が埋め込むのはルータ／クライアントのマップ IPv4 でありエンドポイントではないため、綴られた IPv6 として判定・dial される。拒否フローには拒否返答に先立ち commit 済みの `sandbox.network_denied`（`layer=name|ip`、`proto=tcp`、`dest`、`port`、`decision`、`rule`、`session_id`）が emit され、確立したフローには `sandbox.network_allowed` が emit される。カーネル側の SBPL 拒否（プロキシを迂回した直接 connect）はユーザ空間から観測不能 — 監査される拒否はプロキシ自身の評価結果である。
- プロキシ自身の解決から発行される名→IP grant は固定 5 分キャップを持つ — `getaddrinfo` は応答 TTL を返さない — そして許可された名に対してリゾルバが実際に供給したアドレスだけを、包含規則の proto/port 修飾の下で再許可する。
- fail-closed 順序: リスナー bind・プロファイル生成・spawn は全て起動前に拒否される。プロキシタスクや fail-closed 監査 sink の喪失は workload のプロセスグループを kill する（egress はどのみち loopback のみ — 監督は「取り残さない」ためのもの）。起動ウィンドウ内の workload 終了は workload 自身の結果として扱う — プロファイル拒否・exec 失敗・短時間で終了した workload は区別不能であり、ネイティブ経路が文書化するのと同じ扱い。
- シグナルは workload のプロセスグループへ転送され、終了コードは子のものを伝播する。ポリシー表現の拒否は exit 2。

**固定の限界**（`--report.limitations` にも出力）: Go のように macOS（`trustd`）に証明書の検証を任せるプログラムは、`defaults.network`（版3）に `system-certificate-check allow=#true` がなければ、どのサーバーの証明書も検証できない。これを書くと、プロキシを通らない経路が1つ開く — `trustd` は、証明書に書かれた URL を、どの Web サーバーからでも、頼んだプログラムの代わりに取りに行く。TCP のみ（UDP は全面拒否、UDP 対応の allow 規則は未強制として警告される — また `proto=udp` 専用の `localhost:port` 規則は `remote tcp` 規則を emit しない。SBPL は proto 修飾を表現できないため、emit は拡大を拒否する）。注入されたプロキシ環境変数を無視するアプリケーションは、ポリシーが許したこのマシンのポートにしか接続できない — fail-closed ではあるが実際の互換性限界。プロキシタスクはランチャー内の信頼コード — ランチャー侵害は機構を無効化する（supervisor を信頼しない境界が要る場合、Apple Container の VM/NAT 隔離が文書化された強い経路 — `container` バックエンドのホスト側ゲートは別設計であり、ここでは実装しない）。資格を得たホストプロセスはプロキシを利用し得る。カーネル SBPL 拒否は監査レコードを残さず、ポリシー評価前のプロトコル層拒否（不正ヘッド・`http://` の URL でない非 CONNECT 要求・資格なし）も `proxy_stats` カウンタのみ — `sandbox.network_denied` は宛先判定のみを記録する。発行 grant の TTL キャップ。名前解決は絶対問い合わせのため、ホストリゾルバの検索ドメイン経由でしか存在しない短い名前は解決に失敗する（ポリシーが判定したのは問い合わせ名であってその展開形ではない）。IP 宛先は埋め込みアドレスが実際にエンドポイントである翻訳 spelling（v4-mapped・NAT64 `64:ff9b::/96`・設定済みの信頼 NAT64 prefix）のみ埋め込み端点として判定される — 6to4・Teredo・未宣言の翻訳 prefix は綴られた v6 として判定・dial される。`sandbox-exec` は deprecated でカーネルの受理シグナルを持たない — 本経路はプロキシを追加するのであって境界を強化しない。**フォールバックなし** — 起動できなければ `sandbox-exec` 単体経路へ黙って代替せず拒否する。

通常の `run` も、`policy version=4` で宛先を限ったワーカーには同じプロキシを使う（[ポリシーの書き方](policy-authoring.ja.md)）。通信を一切許していないワーカーと、宛先がこのマシンのポートだけのワーカーには使わない。Windows の AppContainer でも、接続を許したワーカーに使う（全宛先と着信の両方を許したワーカーを除く）。`--report` は、このプロキシを使うワーカーのうち起動したものごとに `mechanism.selected: "macos-connect-proxy"`（Windows では `"windows-connect-proxy"`）と示し、`mechanism.connect_proxy` にプロキシの計数を載せる。`plan` が示すのは最初に起動するワーカーの機構である。各ワーカーの宛先は `worker_plan.workers` の `grants` と `denies` に、方式ごとに何を制限できるかは `worker_plan.mechanisms` の `destination_limits` に出る。v3 までの `run` は変わらない — `plan` は引き続き macOS の層を Auditor 限定として報告する。本コマンド自身の `--report` はこの機構を次のように示す（`capability.mechanism: "sbpl-loopback-connect-proxy"`、egress 層 `os: "connect-proxy"` / `"connect-proxy + sbpl loopback pin"`、`proxy_stats` カウンタ）。不具合時の戻し先は v3 までのポリシーでの `run` — host エントリは従来どおり RPC 層のみである。

### 4.14 `capability-matrix` — 機械可読機能マトリクス

OS 別の能力カタログを 1 つの JSON オブジェクトとして標準出力に出す。`plan`/`--report` や PoC レポートが機構名や要求条件 id を引くのと同じモデルから生成されるため、起動経路が報告しない能力をこの文書が主張することはない。

**使用法:**

```bash
mcp-writ capability-matrix
```

文書は `schema_version`（`1`）、`positioning` ブロック（Linux 第一の設計と `--isolation` 推奨）、全機構共通の `common_controls`、機構ごとの行（`linux-native`、`linux-unotify`、`linux-namespaced`、`linux-ebpf`、`linux-destinations`、`macos-sbpl`、`macos-connect-proxy`、`windows-appcontainer`、`windows-connect-proxy`、`windows-psec`、`generic-none`）、`--isolation` 境界ごとの行を持つ。各機構行は `status`（`adopted` / `adopted-conditional` / `opt-in` / `poc` / `none`）、層ごとの egress 適用状況（`os` はその層を評価する OS 機構を名指す — TCP connect の port だけを縛り宛先を持たない Landlock netport 規則のような部分的機構も含む。`os: null` は OS 機構が一切届かない層 — そこでは RPC/Auditor 面が適用を担う）、対応する宛先 `granularity` と `transports`、`requires` / `optional` のホスト条件 id、`select` / `refuse` の条件を記す。環境が満たせない機構は拒否し、別経路への暗黙の代替は行わない。`--report` の `missing` メンバに記されるのは起動プローブが実測する `requires` id のみであり、それ以外の id（`x86-64` など）はポリシー/spawn/init 時に検査される要求を名指す — 満たせない場合は起動が固有の経路で拒否される。同一行の id は `plan`/起動レポートでは `target.sandbox_mechanism`、PoC の `--report` では `capability.capability_id` として出力される — メンバ名は2系統だが指すカタログ行は同一。

[capability-matrix.json](capability-matrix.json) がコミット済みの写しで、`capability_matrix` テストターゲットが再生成して差分を照合する — カタログ変更に文書の再生成が伴わない場合は CI が失敗する。マトリクスは実行したマシンではなく製品を記述する。起動ごとの証拠は引き続き `plan`/`--report` の出力に残る。

### 4.15 `check` — ポリシードリフト再検証

ポリシーが宣言する完全性 pin を、このホスト上の現行アーティファクトに対して再検証する。ワークロードは起動しない。`generate-policy` の草案が持つダイジェストは生成時点の1ホストの値であり、`check` はファイル・イメージ・公開 tools/list がポリシーの pin からずれたことを検出するゲートである。生成 → レビュー → デプロイのループを閉じ、CI に置ける形をしている。

**使用法:**

```bash
# ファイル pin（binary-hash / entrypoint-hash / lockfile-hash）:
# pin の `target=` を再ハッシュする。コマンドは不要
mcp-writ check --policy policy.kdl

# tools-list-hash + 起動束縛: `-- <command>` はサーバーの起動 argv —
# `generate-policy` の live discovery と同じ要領（Warden サンドボックス
# 内: 制限環境・deny-all egress・private TMPDIR。ここでも
# `MCP_WRIT_SKIP_SANDBOX=1` は同じダウングレードを取り、OS
# サンドボックスと子孫プロセスの寿命管理が外れて制限環境と専用
# TMPDIR は残る — 未レビューのサーバーは使い捨ての VM やコンテナ
# の中で扱うこと。`--unsafe-discovery-best-effort-lifetime` は
# サンドボックスを維持したまま寿命境界だけを外す、より狭い
# opt-out — macOS / writable cgroup v2 の無い Linux で必要。ドラフト
# 生成時に `--discovery-helper` を付けた場合は同じ指定が必要）で spawn
# して新しい tools/list を pin と照合し、さらに binary-hash /
# entrypoint-hash の target がその起動を束縛するかも再検査する
mcp-writ check --policy policy.kdl -- python server.py

# docker-manifest-hash: ローカルの engine inspect のみ — pull はしない。
# `target=` がファイルを指す場合はファイルとして再ハッシュされる
# （ネイティブ `run` が同じエントリに行う検証）
mcp-writ check --policy policy.kdl --engine docker

# 複数サーバーのポリシーは起動と同じく1サーバーに束縛する
mcp-writ check --policy policy.kdl --server svc-b

# stdout を配管向けに清潔に保つ: JSON 結果をファイルへ書く
mcp-writ check --policy policy.kdl --report check-report.json

# ルートポリシーディレクトリ外の args_schema @file 参照を明示的に許可する
mcp-writ check --policy policy.kdl --allow-external-schema
```

`check` は既定で `args_schema="@file"` の読み取りをルートポリシー文書のディレクトリ内に限定する。参照は相対パスでなければならず、`..` を使えず、canonical な対象がそのディレクトリ内に残る必要がある（`include` されたファイルや `when` ブロック内の参照でも同じ）。これにより、信頼できないポリシーツリーの検査が、無関係なホストファイルを読む confused deputy になることを防ぐ。管理されたデプロイで外部のスキーマファイルを共有する場合は、`--allow-external-schema` が意図的な opt-in である。なお、この限定が束縛するのは表記パスであって背後のオブジェクトではない — ポリシーツリー内に仕込まれた hardlink は、ツリー外にも名前を持つオブジェクトを指し得るため、レビュー対象ツリーの外に由来するバイトがツリー内の表記経由で読まれ得る。完全性は損なわれない — スキーマのバイトはロード時にインライン化され、`policy resolve` は canonical 出力にそれを verbatim で出力し、effective-policy ハッシュは実際に読まれた内容そのものを認証する — しかしポリシーツリーがオペレータ以外から書き込み得る場合、内容がツリー内に由来すると仮定せず、**emit された**スキーマテキスト自体をレビューすること。

**再検証されるもの:** *束縛済み*ポリシー（`extends` / `include` / `when` 解決、`--server` 適用済み — `run` が強制するのと同じポリシー）の `binary-hash`、`entrypoint-hash`、`lockfile-hash`、`docker-manifest-hash`、`tools-list-hash` の全 pin。ファイル pin は起動時検証器と同じ SHA-256 で再ハッシュされる。イメージ pin はローカルの `engine inspect` を使う（`--engine` で docker / podman / buildah / wslc を選択、省略時は自動検出）。inspect は `plan` の `image.inspect` と同じく時間上限付き — 応答しないデーモンはチェックをハングさせず、その pin は `unreadable` として報告される。`tools-list-hash` は `-- <command>` で新しい `tools/list` を取得する必要がある。実行できなかった pin は `unverified` であり、暗黙にスキップされない — drift として数えられる（inspect が成功しても repo digest を持たないイメージは `mismatch` ではなく `unverified`: ローカルビルドのイメージには比較対象のマニフェストダイジェストがない）。

`docker-manifest-hash` の `target=` には2つの意味がある: `run-image` 起動ではイメージ参照だが、ネイティブ `run` では他の pin と同じくファイルハッシュされる。`check` はアーティファクトに従う: `target=` がファイルを指せばファイルとして再ハッシュし、それ以外はイメージ参照として inspect する。ファイル判定はチェック実行時に行われるため、pin 作成時にはファイルだった `target=` が削除されて存在しなくなった場合も inspect 側に倒れる（エンジンが解決できなければ `unverified`、inspect が失敗すれば `unreadable`）— ファイル不在としては報告されない。

`-- <command>` は、ネイティブ `run` の spawn 前に `bind_launched_workload` が強制する起動束縛も再検査する: 各 `binary-hash`/`entrypoint-hash` の `target=` は解決済み実行ファイルと正規化一致しなければならず（entrypoint は代わりに最初のペイロード引数を指してもよい）、ペイロードに束縛された entrypoint はインタプリタへの binary pin とモデル化済みオプション文法をさらに要求する。内容は検証できるが target が起動に対応しなくなった pin は `mismatch` を報告する（移動されたバイナリを再 pin し忘れたケースは pass ではなく drift）。コマンドが無ければ起動 argv は不明なため内容のみ再検証する。なお pin が起動を束縛するのに十分な identity pin をポリシーが持つかどうかは drift ではなく `plan` の `hash.identity` が扱う問題である。

**未解消 `// REVIEW` マーカーは帯域内の drift。** `check` は `MCP_WRIT_REVIEW_MODE` を強制しない — ロード時に死ぬ診断面は、報告すべきマーカー自体を隠してしまう。マーカーのあるポリシーは `reason.code` = `unresolved_review` の `drifted` となり、各マーカーがファイルと行とともに `review_markers` に列挙される（`extends`/`include` の祖先ファイル由来も含む）。スキャンはロードされたソーステキスト全体に及ぶため、環境が選択しなかった `when` 領域内のマーカーも計上される — 未解消のマーカーはファイル内のどこにあっても drift である。

各マーカーは、ドラフト生成器が出すテンプレート（`// REVIEW: <kind>: <detail>`）と照合して分類される — 先頭の種別トークンと区切りによる一致で、どのテンプレートにも合わないものは `custom` になる。stderr では `check` が各マーカーの `file:line: text` に続けて、その `kind` と種別の `why`（何を判断すべきか）・`how`（代表的な解消方法）を出す。同じ種別が複数あるときは件数・上限付きの位置一覧・案内 1 回に集約する。`remediation[]` は存在する種別ごとの次の判断を列挙するため、`unbound-tool` が十数個並ぶディスパッチャ型草案でも、短い作業リストとして読める。

`check` は常に **native** ターゲットを評価する — このホストに見えるアーティファクトが対象である。別プラットフォームの機構を要求するポリシー（例: Landlock 専用ポリシーを Windows ホストで検査する場合）は `drifted` ではなく `invalid` となる — drift はアーティファクトについての結果であり、クロスターゲットの能力計画は `plan` の領分である。

**終了コード** は `plan` と同じ規約: `clean` は 0、`drifted` は 1、`invalid`（不正な呼び出し、ロード不能なポリシー、束縛不能な複数サーバーポリシー）は 2、`error`（`--report` が書けない等）は 1 — `drifted` と `error` は `status`/`reason.code` で区別する。

**結果 JSON**（`schema_version` `"1"`）: `status`、`reason.code` + `reason`、`target`、`policy`（ロードされたポリシーの監査用識別情報）、`pins[]` — 各要素は `server`、`pin_type`、`target`、`status`（`verified` / `mismatch` / `unreadable` / `unverified`）、`expected`、`actual`（アーティファクトが読めた場合に観測したダイジェスト）、`detail` — に加えて `review_markers[]`（`file` / `line` / `text` / `kind` — `unbound-tool` などの生成テンプレート名、手書き注記は `custom` / `why` — 判断が必要な理由 / `how` — 代表的な解消方法）、`warnings[]`（ポリシーロード時の所見 — `{kind, file, line, message}` — `replaced`・`schema`・`tool-union`・`cancelled-allow`・`literal-wildcard` の kind を含む）、`worker_plan`（`version=4` のポリシーのワーカー構成。それ以外では `null`）、`migration`（後述の version-3 プレビュー — `version=3` のポリシーでは `null`）、`remediation[]` を持つ。`--report` でファイルを指定しない限り JSON は stdout に出る。人間向けの要約と remediation はどちらの場合も stderr に出るため、stdout は常に JSON 結果として安全に消費できる。

**version-3 移行プレビュー:** 束縛済みポリシーが `version < 3` を宣言している場合、`check` は同じ文書を v3 合成規則でもう一度解決し — `policy resolve --version-diff` と同じ計算だが、文書レベルで止めずホストのネイティブ enforcement 対象に対して検証する — 結果を `migration` メンバに載せる: `{declared_version, candidate_version: 3, status, fields[], reason}`。`status` は `unchanged`（実効フィールドが一つも動かない — `version=3` に書き換えても意味は変わらない）、`fields_differ`（`fields[]` が動くフィールドごとに `declared`・`simulated` の値を並べる）、`simulation_failed`（`reason` が v3 規則でのロード失敗を示す）のいずれか。stderr には `info: policy version N — …` の情報行を 1 行出す。このメンバは `warnings` と同じく情報扱いで、`status`・`reason.code`・終了コードは動かない。プレビューは文書を読み直して再ロードするため、2 回の読み取りの間にファイルが変わると古い差分になり得る。またメンバ名は `--version-diff` の JSON と異なる（`migration` は `candidate_version`/`status`/`reason`、`version_diff` は `simulated_version`/`simulated_error`）。検証の深さも異なる: プレビューは check 自身のロードと同じ target-aware な検証を適用するため、enforcement 対象だけが拒否する合成 — union された継承 deny が継承 allow の配下に落ちる場合 — はここでは `simulation_failed` と報告されるが、対象非依存の `--version-diff` ではフィールド差分として描かれる。移行は任意 — `policy resolve --version-diff` で差分を確認してから、結果が意図に合うときにファイルを `policy version=3` に書き換える。

**drift への運用:** `drifted` 結果は動いたものを名指しする。`mismatch` / `unreadable` の pin については、アーティファクトを突き合わせる — デプロイ先ホストで草案を*別ファイルに*再生成（`generate-policy`）し、デプロイ済みポリシーと差分を取り、変更をレビューしてから pin を更新する。不一致を pin の削除で解消してはならない。`unverified` の `tools-list-hash` には `-- <command>` を付けて再実行し、`docker-manifest-hash` はエンジン解決と pull 状態を確認する（`check` は pull しない）。`unresolved_review` には各マーカーを解決する — stderr の要約が種別ごとの `why`/`how` を、`remediation[]` が種別ごとの次の判断を示す — その後コメントを消す。その後 `MCP_WRIT_REVIEW_MODE=refuse` が、レビュー完了後のロード経路を強制し続ける。

### 4.16 `policy` — 合成ポリシーの検査

`policy resolve` は起動時と同じ方法で KDL ポリシーを合成し — `extends`、`include`、条件に合った `when` ブロックを解決し — 実効ドキュメントと、合成が記録した出所を出力する: 各フィールドをどのファイルが書いたか、その書き込みが先行する宣言を `set` / `union` / `replace` / `prune` のどれで扱ったか。検証はホストのネイティブ enforcement 面ではなくドキュメントレベルに留まる — 検査コマンドは、別のターゲットでだけ表現できるルールを持つポリシー（Linux ゲスト向け export の宛先別 egress や、Windows ホストで `dns-gate` 自体が強制する名前ルール）でも使えなければならず、各 enforcement コンシューマは起動・export・listener 開始時に実ターゲット向けの検証をやり直す。

**使い方:**

```bash
# 合成後の KDL が stdout に出る — パイプ可・再読み込み可
mcp-writ policy resolve --policy policy.kdl

# 出所と警告を JSON で（合成後の KDL は `kdl` メンバに入る）
mcp-writ policy resolve --policy policy.kdl --format json

# 別の環境・サーバー識別として解決する
mcp-writ policy resolve --policy policy.kdl --env production
mcp-writ policy resolve --policy policy.kdl --server svc-b

# v2/v3 の合成規則で動く実効フィールドを比較する
mcp-writ policy resolve --policy policy.kdl --version-diff

# ルートポリシーディレクトリ外の args_schema @file 参照を明示的に許可する
mcp-writ policy resolve --policy policy.kdl --allow-external-schema
```

`check` と同様、`policy resolve` も `--allow-external-schema` がない限り `args_schema="@file"` の読み取りをルートポリシー文書のディレクトリ内に限定する。相対参照は引き続きそれを書いたファイルのそばで解決されるが、既定の検査モードでは絶対パス、`..`、canonical な対象がルートディレクトリ外へ出る参照を拒否する。

`--format kdl`（既定）は合成ドキュメントのみを stdout に書く — `to_kdl` と同じシリアライズ — ため、出力は diff・コミット・再読み込みができる。出所ログ、ロード時の警告（後のファイルが置換した継承項目、スキーマ緩和の注記、弱められた posture）、未解消の `// REVIEW` マーカーは stderr に出る。`--format json` の出力は、`schema_version`（`"1"`）、`status`、`policy`（`version`、`hash`、`document_hash` など）、`kdl`（合成ドキュメント）、`provenance[]`（`field`、`file`、`line`、`op`、`items`、`replaced[]` — 貢献したファイルごとに、その書き込みが捨てた項目数）、`review_markers[]`（`{file, line, text}` — ロードで見つかった未解消の `// REVIEW` マーカー）、`warnings[]`（`{kind, file, line, message}`）を含む 1 つのオブジェクトである。実行時と同じサーバー選択・環境でスナップショットをレビューし、保存したその出力から `MCP_WRIT_POLICY_APPROVAL_SHA256` を設定する。

- ネイティブ起動には `.policy.hash` を使う。`.policy.trusted_root` を確認し、`.policy.filesystem[]` の各項目で `declared` と `resolved` を照合する。固定部分の `identity` と `exists` も確認する。`exists` が false なら `identity` は最も近い既存の祖先を示す。パス解決に失敗すると `.policy.hash` は `null` になり、`.policy.approval_error` に原因が出る。
- `dns-gate` とホスト側のゲスト向け export には `.policy.document_hash` を使う。これはホストのファイルシステムに依存せず合成済み文書を認証する。対象環境で強制できる内容は各バックエンドが検証する。

出力文書から同じ強制契約を復元できない場合は両ダイジェストとも `null` になる。監査ログのポリシーハッシュは従来どおりである。

`--version-diff`（`policy version=3` への移行補助）は同じ文書をもう一方の合成規則バージョンでもう一度解決し — v3 宣言のポリシーは v2 の規則で、その逆も同様 — 規則変更で動く実効フィールドをすべて報告する: 置換だった箇所の和集合、それを取り除く deny、置き換えではなく積み上がるツールスコープ。`--format kdl` では差分はドキュメント先頭の `//` コメント行に入り、`--format json` では `version_diff` メンバ（`{declared_version, simulated_version, fields[]}` — `field`・`declared`・`simulated`。もう一方の規則で文書を合成できない場合は `simulated_error`）を追加する。シミュレーション側のロードはマージ規則だけを変える — 文法は宣言されたバージョンのまま — ので、ファイルを書き換えずに「version=3 に上げる（または戻す）と何が変わるか」に答える。

`--env` は `when` ブロックが評価する値を与える — 省略時は環境変数 `MCP_WRIT_ENV` がそのまま使われ、起動時のロードと同じ見え方になる。`--server` は複数サーバーのポリシーを 1 つの識別に束縛する（`run`/`plan`/`check` と同じ選択）。`policy resolve` は `MCP_WRIT_REPLACE_MODE` も `MCP_WRIT_REVIEW_MODE` も強制しない — ロード時に死ぬ検査コマンドは、示すために存在する所見自体を隠してしまう。

**終了コード** は `plan` と同じ規約: `resolved` は 0、ロードまたはバインド失敗は 1（`status` `error`）、呼び出し不正は 2（`status` `invalid`）。`--format json` では失敗も stdout に JSON オブジェクトとして出るため、機械可読チャネルが保たれる。

## 5. ポリシーリファレンス

ポリシーファイルは [KDL](https://kdl.dev/) で記述する。MCP Writ はロード時にポリシーを検証し、不正な設定は拒否する。完全なサンプルは [policy.example.kdl](../policy.example.kdl) を参照。

### フィールドリファレンス

| ノード / プロパティ | 型 | 必須 | デフォルト | 説明 |
|-----------------|------|----------|---------|-------------|
| `policy version` | integer | はい | — | ポリシーフォーマットバージョン（`1`〜`4`。`deputy` ブロックや `mcp` ルールなどのスキーマ v2 機能を使う場合は `2` が必須。`3` は合成規則を「既定は追加・置換は明示（`replace=#true`）」へ切り替える — [ポリシー作成ガイド](policy-authoring.ja.md#policy-version3--既定は追加置換は明示)参照。`4` はワーカーごとの権限を宣言する版で、プラットフォームが強制できる場合に起動する — [ポリシー作成ガイド](policy-authoring.ja.md#policy-version4--ワーカーごとの権限先行版)参照） |
| `transport` | ノード | いいえ | stdio | `type="stdio"`（HTTP listen はパースされるが v1 の実行パスではない） |
| `extends` / `include` | パス文字列 | いいえ | — | KDL の継承または分割（含むファイルからの相対パス。循環は拒否）。宣言されたフィールドは継承済みの値を上書きし — 取り込むファイルの祖先やマッチした `when` 由来の値も対象 — マージで fail-secure の姿勢（リスナ許可・外向き全開・`secret-overlay`・監査フラグ・`environment` 制限）が弱まる場合、その宣言を行ったファイル名付きでロード時に警告される |
| `defaults.filesystem` | `allow` / `deny` | いいえ | 空 | Linux Landlock パス。`mode="read"`（デフォルト）、`mode="write"`、または `mode="exec"`。Landlock は加算型制御のため、許可した親パスの下で子パスを拒否するポリシーは OS 層で表現できず、読み込み時に拒否される。`mode="exec"` はワークロードが *コードをマップしてよい* ディレクトリを示す — macOS では `file-read*` + `file-map-executable` を発行して dyld が非システム dylib をロードできるようにする。Linux では read 同等（Landlock の読み取り権が `Execute` を含むため）、Windows では読み取り専用 ACL 付与として扱う（実行可否は readability に従う）。exec は read を含むが write は含まない — writable な許可とどちらの向きでも重なるパスは読み込み時に拒否される（writable+executable ディレクトリは drop-and-run チャネル）。`mode="exec"` はグローバル専用: ツール単位 `filesystem` に起動時のコードマップ権はないため、同スペルはそこでは拒否される。**Windows:** これらのパスは **グローバル** リストからの AppContainer ACL 付与になる。照合は **大文字小文字を無視** する。`/workspace` のような POSIX ルートはカレントドライブへ書き換えない |
| `defaults.filesystem` `secret-overlay` | bool | いいえ | `#true` | 予約済み秘密パスは allow glob に含まれても拒否。`#false` でオプトアウト。allow glob は予約集合を上書きできない。TOCTOU（Auditor 検査と子の `open` の間の置換）は Warden の責務 |
| `defaults.syscalls` | `allow` 名 | いいえ | 空 | seccomp 許可リスト。ホストのアーキテクチャにある Linux v6.12 のシステムコール名をすべて使える。それ以外の名前は警告を出して読み飛ばす |
| `defaults.environment` | `allow` 名、`inherit-parent` | いいえ | 省略時は制限 | 子プロセスの環境ポリシー。既定では（ノード省略時を含め）サーバーには `PATH`、Windows のシステム変数、起動経路が専用一時ディレクトリを割り当てた場合の TMPDIR/TMP/TEMP 上書き（macOS サンドボックス・self-test・discovery。AppContainer は `AC\Temp` へ再割り当て）、`allow` に列挙した各変数（親からコピー）だけが渡される。列挙したが親に存在しない名前は未設定のまま（名前のみ・値は記録せず、`launch.env` 制御/観測、`server.connected` の `env_missing=`/`env_path_missing=` トークン、stderr 警告で診断される。単一絶対パス値が実在しない名前は `env_path_missing=` に載る）、その他の変数はすべて落とされる。`inherit-parent #true` は親環境の全継承を明示的なダウングレード opt-in として復活させる（`server.connected` と起動レポートに記録される — 親環境に届く秘密はワークロードにも届く）。`allow` と `inherit-parent` は併用不可。Warden が Linux/macOS/Windows の spawn 時に適用し、`--dry-run` と `MCP_WRIT_SKIP_SANDBOX` の実行でも有効。tool/profile/server-defaults/server 配下の `environment` は読み込み時に拒否。名前は非空で `=` と NUL を含まないこと。Windows では大文字小文字を区別せず、その他の OS では完全一致で照合。`--windows-mechanism psec` では非空の `allow` リストと `inherit-parent #true` の両方がロード時に拒否（PSEC が子環境自体を管理 — プラットフォーム注記参照） |
| `defaults.network` | `allow` / `deny` `host=` | いいえ | 空 | Auditor によるアウトバウンドホスト検査。受理される `host` はホスト名、`*`、`*.example.com`、IPv4、IPv6（`::1` または `[::1]`）。URL や `host:port` も**受理され**、比較前に `normalize_policy_host` でホスト名へ畳まれる（スキームとポートは別途強制しない）。Linux Landlock ABI 4 の TCP ポート制限はホスト名・UDP を覆わない。**Windows:** AppContainer はホスト単位の allowlist を強制できない — 空でない `allow` と `deny host="*"`（`deny_all_others=true`）の組み合わせはロード時に拒否されるため、OS deny-all（allow 空）か無制限（`allow host="*"`）を使い、宛先検査は `tool.network` / Auditor に置く。`--windows-mechanism psec` では `allow` の全エントリが素の IPv4 リテラルならこの組み合わせが受理される（実際の egress ルール）。ホスト名・IPv6・`host:port` 形式は拒否。`allow`/`deny` は `cidr="ADDR/PREFIX"`（IPv4/IPv6）も受理する — `host=` の名前層とは別の IP 層ルールで、ホストビットをマスクして正規化され、IP リテラルの宛先に照合される。`psec` では IPv4 `/32` のみ表現可能。`host=` の IP リテラルは `/32`/`/128` ルールとして IP 層にも射影される。`host=` エントリは、リゾルバが向けられたワークロードに対して [`dns-gate` リゾルバ](#49-dns-gate--ポリシー評価-dns-リゾルバ)の名前ポリシーとしても機能する。スキーマ v2 では `allow unix=` を追加 — 制限された Linux ネイティブ経路向けの AF_UNIX opt-in で、`"*"` はファミリ全体を開き、絶対ソケットパスは接続指向 unix ソケットのうち、そのパスに起動時に存在するソケット inode だけを Landlock `ResolveUnix` スコープ付きで再許可する（ABI v9・カーネル 7.1。古いカーネルではファミリを黙って開くのではなく起動を拒否）。このピン留めが制限するのはサンドボックス化された Landlock ドメインの外で作られたサーバーソケットであり、同一またはより深い入れ子ドメインで作られたサーバーソケットはそのパス検査なしで到達できる。`unix=` は許可専用で `proto=`/`port=` を取らず、Linux 以外のターゲットでは読み込み時に、表現できない namespaced 経路では選択時に拒否される |
| `server` / `tool` | ノード | いいえ | ツールなし | 記載のないツールは拒否（デフォルト拒否） |
| `tool` `deny` | bool | いいえ | `false` | `deny=#true` でツールをブロック |
| `tool` `args_schema` | string | いいえ | — | `params.arguments` のみの JSON Schema。`arguments` 省略時は `{}` として検証。対応キーワード: `type`（文字列または型名の配列）、`properties`、`required`、`additionalProperties`、`items`、`enum`、`const`、`minimum`/`maximum`、`exclusiveMinimum`/`exclusiveMaximum`、`multipleOf`、`minLength`/`maxLength`、`pattern`、`minItems`/`maxItems`、`uniqueItems`、`anyOf`/`oneOf`/`allOf`、同一文書内 `$ref`（`#`、`#/…`、`$defs`/`definitions` 経由。外部参照は拒否。深さと結合評価には上限あり）。`format`、`description`、`title`、`default`、`examples`、`$schema`、`$id`、`$comment` は注釈として受理 — `format` は検証しない（draft-2020-12 の既定）。それ以外は fail-closed: `version=2` ではロード時の走査がツール名とキーワードを示して拒否、`version=1` では警告付きでロードし、呼び出し時に拒否する |
| `tool` `input_responses` | string | いいえ | `auto` | MRTR の `params.inputResponses`: `auto`（スキーマ、`side_effect`、実効的な filesystem/network/syscall 制約を持つツールでは拒否）、`deny`、`allow`、`inspect` |
| `tool` `side_effect` | string | いいえ | — | `"read_only"` / `"write"` / `"network"` / `"execute"`。未知値は読込失敗。`read_only` は write glob、ツールの `network` サブポリシー、プロセス実行と併用不可。`write` とプロセス実行（`process deny-all` 以外）の組み合わせは読込エラー。Auditor は `read_only` へのホスト / URL 引数も拒否する |
| `tool.filesystem` | `allow` / `deny` | いいえ | 空 | ツール単位のパス glob |
| `tool.filesystem` `require-path` | bool 子ノード | いいえ | `#true` | `#false` は明示的な空の許可リスト（`allow none=#true`）との組み合わせでのみパスなし呼び出しを許可。指定されたパスはすべて拒否。tool・profile・server-defaults 内で使用でき、グローバル defaults では使用不可 |
| `tool` `deputy` | `role=` + `extract` / `shape` 子ノード | いいえ | — | スキーマ v2 限定。`confused_deputy_protection` が必要。`role="discover"`（相関の合う正常終了応答が `known_paths` を育てる）、`role="use"`（抽出した要求パスはすべて発見済みでなければ拒否。抽出失敗・上限超過も拒否）、`role="none"`（固定名ツールを互換マッピングから外す）。[詳細](#confused_deputy_protection) |
| `tool` `arguments` | `opaque` 子文字列 | いいえ | — | スキーマ v2 限定。資源を決して運ばない引数欄を宣言する — 裸の名前は `params.arguments` の最上位キー、`/params/arguments/…` の JSON Pointer は入れ子メンバーを指す（配列は透過、`*` は拒否。1 ツール最大 64 欄）。免除するのは未認識フィールド拒否のみ — 秘密パスの綴りや資源形の値は分類され続け、`read_only` はホスト / URL を拒否し続ける。`extends` / `include` / `when` 経由では和集合でマージ。[詳細](policy-authoring.ja.md#declaring-opaque-argument-fields) |
| `when environment=` | ノード | いいえ | — | `MCP_WRIT_ENV` が一致するときだけ適用 |
| `confused_deputy_protection` | bool | いいえ | `false` | 明示した役割で動くオプトインの list→read 検査: `deputy` ブロック（スキーマ v2）が発見／利用役割を結び付け、固定名 `list_files` / `list_directory`（発見）と `read_file`（利用）は明示的な互換マッピングとして残る。役割の結び付かない名前にはこの機能の検査はかからない（他のポリシー検査はすべてそのまま適用）。子プロセスごとに 1 つの `known_paths` — MCP セッションでも `requestState` でもなく、インターリーブしたクライアントは集合を共有する。[詳細](#confused_deputy_protection) |
| `trajectory` | bool + `after` 子 | いいえ | off（省略または `trajectory #false`） | オプトインのプロセス局所連鎖。`requestState` には結びつけない。許可ツールすべてに `side_effect` が必要。成功時のみ状態更新（`isError` / JSON-RPC error / `input_required` は検証済みマーカーを立てない。転送キャンセル・拒否応答・JSON-RPC `error` / `result.isError=true` 応答・`input_required` 中断は部分実行の可能性があるため未検証 deny 候補として残り、その `side_effect` は `after` 照合に効く）。同一ツールの URL 持ち込みは拒否、パスのみの再呼び出しは対象外。`deny-next` は `read_only` / `write` / `network` / `execute` を受け付けるが、ホスト / URL 引数検査に展開するのは現在 `network` のみ。例: `after side_effect="read_only" deny-next="network"` |
| `logging` | `level=` | いいえ | `"info"` | ログレベル（`"trace"`, `"debug"`, `"info"`, `"warn"`, `"error"`。通常の CLI と runner は、`-v` 未指定時にこの値でロガーを初期化する。CLI の `-v` が指定されている場合は CLI が優先される） |
| `server` `binary-hash` | `"sha256:<64hex>"` + `target=` | いいえ | — | 解決済み `argv[0]` イメージ（ネイティブ実行ファイルまたはインタプリタ）の `sha256` ダイジェスト。起動時にターゲットが起動実行ファイルと正規化同一で一致しなければ fail-closed。任意で `approved=` メモ |
| `server` `entrypoint-hash` | `"sha256:<64hex>"` + `target=` | いいえ | — | スクリプトペイロードの `sha256` ダイジェスト。ターゲットは起動実行ファイルか最初のペイロード引数でなければならない。`python -m`、`npx`、inline eval には束縛対象がなく、架空のハッシュを書いてはならない |
| `server` `lockfile-hash` | `"sha256:<64hex>"` + `target=` | いいえ | — | 依存ロックファイル（package-lock.json、requirements.txt 等）の `sha256` ダイジェスト。起動時に検証されるが、単独ではプロセスを束縛できない |
| `server` `docker-manifest-hash` | ダイジェスト + `target=` | いいえ | — | ピンしたコンテナイメージのマニフェストダイジェスト。起動時に検証されるが、単独ではプロセスを束縛できない |
| `server` `tools-list-hash` | `"sha256:<64hex>"` | いいえ | — | **広告全件** の `tools/list` に対する v4 ダイジェスト（フィルタ後のビューではない）。上記の初見スキャン説明を参照 |

`policy version=4` では、`defaults.filesystem` と `defaults.network` を使えません。代わりに次の項目があります。

| ノード / 属性 | 説明 |
|---|---|
| `runtime` の `filesystem` / `network` / `process` | サーバーのどのプロセスにも、起動のために必要なもの。最上位か `server` の中に書く。`secret-overlay` と `nat64` は最上位の `runtime` に書く |
| `server` の `workers` | `"split"` は権限の違うツールを別々のプロセスで、`"shared"` は全ツールを1つのプロセスで動かす。`control="ツール名"` で、ツール呼び出し以外に応答するプロセスを選ぶ |
| `tool` の `worker` | 同じ名前を付けたツールは、同じプロセスで動く |
| `tool.filesystem` の `allow` / `deny` の `argument=` | 規則を1つの引数に限る。`allow` に `#false` を付けると、どの引数でもそのパスを指定できない |
| `tool` の `process { allow }`、`tool.network` の `inbound allow=#true` | 子プロセスの起動と、接続の待ち受け。書かなければどちらも拒否 |
| `network` の `system-certificate-check allow=#true` | 宛先を限っていても、証明書の検証を macOS に任せられるようにする。`runtime` かツールに書く |

規則と、OS ごとに強制できる範囲は[ポリシー作成ガイド](policy-authoring.ja.md#policy-version4--ワーカーごとの権限先行版)、旧版からの書き換えは[ポリシーを v4 へ移行する](policy-v4-migration.ja.md)を参照。

### パス不要ツールとランタイムのファイルアクセス

echo・計算・ランタイム情報取得などのツールは、実行ファイルの読み込みにOS権限が必要でも、
ツール呼び出し自体にはパス引数を必要としない。起動用のOS権限を `defaults.filesystem` に残し、
ツールのパス許可リストを明示的に空にする。

```kdl
server "example" {
    tool "runtime_info" side_effect="read_only" {
        filesystem {
            allow none=#true
            require-path #false
        }
    }
}
```

`require-path` を省略すると従来のパス必須検査を維持する。`#false` と実効的な読み書きパス許可の併用は読込エラー。
パス抽出・秘密パス保護・ネットワーク検査・`inputResponses` の安全なデフォルトは維持する。
この設定はツールごとにOSサンドボックスを分離するものではなく、プロセス全体の起動用権限も取り消さないため、
サーバ実装の確認は別途必要。この契約と stdio 終了は結合テストで検証する。[開発手順](development.md)を参照してください。

### MCP 2026-07-28 / 2025-11-25 / MRTR（Auditor）

Auditor は引き続き **stdio JSON-RPC プロキシ**。同一ビルドで両方の対応バージョンを検査する。すべてのフレームは転送前に分類・判定される — 要求は規則またはプロトコル機構の通過が必要で、応答は追跡済み要求に相関しなければならない — 加えて `tools/call` は allowlist / `args_schema` / fs / network / 軌跡の各ゲートを通る。

- **`inputRequests`（MRTR）:** `resultType: "input_required"` の中間応答は無条件には転送しない — `inputRequests` の各要素（`elicitation/create` / `sampling/createMessage` / `roots/list`）を追跡済みの元要求に照らして判定する。通るのは、元要求が許可済みの `tools/call` / `resources/read` / `prompts/get` で、元要求の `_meta.clientCapabilities` がその capability を宣言し、サーバーのポリシーに明示的な `mcp` `allow` 規則（スキーマ v2）がある場合だけ。一つでも不許可があれば応答全体を拒否し、クライアントには `-32001` の JSON-RPC エラーを返す。dry-run で転送された拒否済みの元要求は `allowed: false` のままなので、その `input_required` も拒否となる（`--dry-run` では observed として転送される）。
- **リトライ:** MRTR リトライは新しい JSON-RPC id だが、同じツール名の `tools/call` — allowlist / `args_schema`（`arguments` のみ）/ fs・network / `side_effect`、および（有効なら）軌跡検査を再適用する。軌跡はツール名と `side_effect` を見ており、`requestState` は見ない。
- **`requestState`:** 不透明なパススルー。構造化ポリシー入力として解釈しない（HMAC も見ない）。存在は監査ログ。**64 KiB** 超は fail-secure で拒否する — 要求側は全メソッドの `params.requestState`、応答側は `input_required` 中間応答の `result.requestState` に適用する。Confused Deputy も `trajectory` もこれに結びつけない。
- **`inputResponses`:** `arguments` の兄弟なので `args_schema` を迂回する。KDL の `input_responses`（`auto` / `deny` / `allow` / `inspect`）。**安全なデフォルト（`auto`）:** スキーマ、`side_effect`、実効的な filesystem/network/syscall 制約を持つツールでは、`allow` または `inspect` を明示しなければ `inputResponses` を拒否。
- **`-32001`:** mcp-writ のアプリケーションエラー（grandfathered）。MCP 予約ではない。`HeaderMismatch` は `-32020`。
- <a id="frame-cap"></a>**フレーム上限:** 各 JSON-RPC 行は `--max-frame-bytes`（既定 **10 MiB**、MCP TypeScript SDK と同じ境界）に収まる必要がある。上限超過のフレームはその要求だけ失敗する — 終端の改行まで読み捨てるため次フレームは正しくパースされ、読み捨て中もフレーム最上位の `id` を位置によらず追跡する（TS SDK の応答は `id` を末尾に置く）。上限超過のクライアント→サーバー要求は転送されず、回収した id 宛てに `-32001` エラーが返る。上限超過の通知は応答なしに落とされる。上限超過のサーバー→クライアント応答は追跡済み要求のブックキーピングを解放し、その id 宛てにエラーを返す — 相関できない場合は `id: null`。回収したサーバー→クライアント*要求*には 2025 ではサーバーへエラーを返す（2026 は同方向を禁じるためドロップ）。超過フレームは `--dry-run` でも一切転送されない — ドレイン後に残るのは有界ウィンドウと `id` だけだからである。セッションが終了するのは次の 3 つの場合である: 上限を 64 MiB 超えるまで、または上限を超えてから 5 秒以内に改行が届かないフレーム。未応答の要求がある間に届いた、最上位の `id` がない、または読み取れない超過応答。Auditor 自身の*内部* `tools/list`（ページネーション・`list_changed` 再検証）への超過応答 — 検証済みリストを組み立てられないため、他の内部応答拒否と同じく abort する。この上限はフレーム単位 — tools/list の帳簿上限（保持するクライアント元要求 8 MiB、組み立てページ合計 16 MiB）、監査フィールドの 1 KiB 切り詰め、Windows Sandbox リレーの転送チャンク分割はいずれも独立で変更されない。上限を上げると処理中の 1 フレームが占有できるメモリも増える — 上限内のフレームは全体をバッファする。
- **Confused Deputy:** オプトイン（`confused_deputy_protection`、デフォルトはオフ）。役割はツールごとの `deputy` ブロックで明示（スキーマ v2）。ブロックの無いツールには固定名 `list_files` / `list_directory`（発見）と `read_file`（利用）の明示的な互換マッピングが残る。`input_required` 中間応答、JSON-RPC エラー、`isError` 応答は `known_paths` を一切育てない。子プロセス 1 つあたりの `known_paths` で、役割の結び付かないツールにはこの機能の検査はかからない。仕様上 stdio プロセス ≠ セッション。インターリーブしたクライアントは集合を共有する — 推奨はクライアント 1 つにつき子プロセス 1 つ。

仕様: [MRTR](https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/mrtr)、[tools](https://modelcontextprotocol.io/specification/2026-07-28/server/tools)、[versioning](https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning)、[base / エラーコード](https://modelcontextprotocol.io/specification/2026-07-28/basic/)。

### プラットフォーム注記（Windows）

Windows の Warden は Landlock/seccomp ではなく AppContainer を使う。既定は通常の AppContainer トークンで、`MCP_WRIT_WINDOWS_LPAC=1` で `ALL_APPLICATION_PACKAGES` を外す LPAC に切り替わる。LPAC はより強い制約だが一般的なインタプリタでは使えない — Winsock カタログなどのシステムリソースが `ALL_APPLICATION_PACKAGES` の ACE に依存するため Node は `WSAStartup` で終了し、非管理者ユーザはそれらのレジストリキーに ACL を付与できない。ユーザーのプライベートファイルにはパッケージ ACE がないため、既定でもファイルシステムの分離は変わらない。`--windows-mechanism psec` は AppContainer 層を ProcessSecurityEnvironment で置き換える（後述の PSEC 節を参照）。次の規則は `appcontainer` の契約である:

| 制御 | 振る舞い |
|---------|----------|
| アウトバウンド（OS） | 粗いケイパビリティ SID のみ（`internetClient`、`internetClientServer`、`privateNetworkClientServer`）。AppContainer 層にホスト／ポート単位のフィルタはない。`policy version=3` までは、`inbound allow=#true` のない無制限 egress（`allow host="*"`）は**起動時に拒否**される: `privateNetworkClientServer` は着信接続も許すため、ポリシーで明示的に許可する必要がある。`policy version=4` では、接続だけのワーカーに `inbound` は要らない。接続を許したワーカーにケイパビリティを付けず、ワーカーごとのプロキシがホスト・アドレス・ポートを制限する（全宛先と着信の両方を許したワーカーを除く。[ポリシーの書き方](policy-authoring.ja.md)）。 |
| `defaults.network` の allowlist + `deny host="*"` | `appcontainer` では、version 3 までは **ポリシー読み込み時に拒否**。OS deny-all（`allow` 空）か OS 無制限（`allow host="*"` / `deny_all_others=false`）を選ぶ。`psec` では素の IPv4 宛先のみこの組み合わせが表現可能。他の形式は拒否（後述）。 |
| ツール単位の `network` | すべてのプラットフォームで Auditor のみ。`tools/call` 引数を検査する。生ソケットは仲介しない。 |
| ファイルシステムパス | 照合は **大文字小文字を無視**。通常の Win32 表記では、overlap／信頼パス判定のために最終コンポーネントの末尾ドット・空白列（`f...` と `f ` はいずれも `f` を指す）、中間コンポーネント末尾の単一ドット（`work.` は `work` を指し、中間コンポーネントの末尾空白や 2 個以上連続した末尾ドットは literal なオブジェクト名のまま）、および既存の 8.3 短縮名エイリアスをディスク上の長名コンポーネントへ畳み込む。`\\?\` verbatim コンポーネントは Windows が別オブジェクトとして扱うため literal のままとし、解決できないエイリアスは fail-closed で拒否する。`/workspace` のような POSIX ルートは POSIX のまま残り、カレントドライブ（`D:/workspace`）へは **書き換えない**。ツール単位の `filesystem` は Auditor 検査。AppContainer ACL は **グローバル** のファイルシステムリストを使う。 |
| プロセス寿命 | 子プロセスは `KILL_ON_JOB_CLOSE` の Job Object に入り、Job ハンドルが閉じられると子孫を含む全プロセスが終了する。ただしこのフラグは子孫の *生成* 自体は妨げない。起動パスは `PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY`/`PROCESS_CREATION_CHILD_PROCESS_RESTRICTED` を設定せず、AppContainer プロセスの子は通常コンテナトークンを継承する。観測された起動条件（コンテナの付与範囲外にある作業ディレクトリの継承、コンソールなし、stdio パイプのみのハンドル継承）では、ワークロードからの子プロセス起動は拒否された — これは保証された制限ではなく、この起動構成で観測された性質として扱うこと。 |
| ハンドル継承 | 継承されるのは stdio パイプのみ（`PROC_THREAD_ATTRIBUTE_HANDLE_LIST`）。 |
| DACL 付与 | AppContainer SID に付与したアクセスは、サンドボックス破棄時に復元する。各付与は適用前に、現在のユーザー向けに保護した記録にも残す。`mcp-writ` が復元前に強制終了された場合は、次の起動が残った付与とプロファイルを取り除く。実行中の別の起動には触れない。新しい起動はこの回収を最大 120 秒待ち、起動以外の `mcp-writ` コマンドは約 2 秒だけ試みる（大きなツリーへの付与では時間がかかることがある）。記録は `mcp-writ` を実行した場所の `.mcp-writ-appcontainer-recovery` に置く。正常終了すれば消えるが、強制終了された場合は回収されるまで残るため、必要ならバージョン管理の対象から外す。記録を見つけられるのは同じ場所から起動したときだけなので、強制終了の後は同じ場所からもう一度起動するか、毎回 `MCP_WRIT_ACL_RECOVERY_DIR` に決まったディレクトリ（親は作成済みであること）を指定する。実行中の起動は自分の記録を開いたままにするため、そのサーバーは記録を変更・削除・改名できない。ただし、その場所への書き込みを許可したサーバーは、以前の起動が残した記録を削除できる。それが問題になる場合は別の場所を指定する。記録を作成できなければ、警告を記録し、記録なしで起動を続ける。その理由は起動レポートの `plan.limitations` にも残る。記録は電源断に備えたフラッシュをしない。また、0.5.3 より前のバージョンが残した付与には記録がない。付与に失敗したパス（変更できないシステムパスなど）は警告を記録して続行する — アクセスを広げることはないが、拒否とも保証されない。有効なアクセス可否は対象の既存 ACL に従い、既存の ALL_APPLICATION_PACKAGES ACE があればコンテナは引き続きアクセスできる。失敗した付与は起動レポートに `Failed` として記録される。 |
| 宛先別ネットワーク | ロードを通過する `defaults.network allow` エントリ（無制限アウトバウンドのポリシー）は、起動レポートで `skipped` の `net_destination` 付与として表示される — AppContainer のケイパビリティは all-or-none なので、当該エントリは RPC 層でのみ強制される。`policy version=4` でプロキシを使うワーカーでは、プロキシが接続ごとに強制する。 |

ループバック免除は HTTP トランスポート設定に従うが、実装済みランタイムは引き続き stdio のみである。

**PSEC（`--windows-mechanism psec`、opt-in）。** ProcessSecurityEnvironment は AppContainer の機構を、`CreateProcessW` に `PROC_THREAD_ATTRIBUTE_SECURITY_ENVIRONMENT` で渡す FlatBuffers v1.0 spec（`PSEC` 識別子）へ置き換える。構築に先立ち、起動はマシンアーキテクチャでゲートし（`GetNativeSystemInfo` のネイティブプロセッサアーキテクチャ — *マシン* の arch を見るため、ARM64 エミュレーション下の x64 バイナリでも ARM64 と読まれる）、x86-64 以外を拒否した上で、System32 から `processmodel.dll` を読み込み（`LOAD_LIBRARY_SEARCH_SYSTEM32`）、export 群を解決し、`QueryProcessSecurityEnvironmentSupport` と `IsProcessSecurityEnvironmentVersionSupported` がスキーマ 1.x を受理することを要求する — いずれかのレグが失敗するホストは起動を拒否する。spec は `fs_read_write`/`fs_read_only`/`fs_deny` のパスリストと、明示的な default-deny と IPv4 宛先 allow ルールを持つ egress ポリシーを運ぶ。Job Object・stdio パイプ・同一性／ハッシュ検証・Auditor リレー・監査証跡は不変で、レポートは `target.native_windows_mechanism: "psec"` を記録する。表現可能なポリシー範囲を狭める実測上の制約 — いずれもポリシー読み込み時または PSEC の policy-check ステージで拒否され、決してフォールバックしない:

- **環境は機構管理。** PSEC 子は親環境を継承せず、`CreateProcessW` は呼び出し側の `lpEnvironment` を拒否する（エラー 203）。`defaults.environment` の `allow` エントリと `tmpdir` 上書きは拒否。空の `environment` 制限ノードは構造的に成立する（子は機構管理のセットだけを見る）。
- **ファイルシステムエントリは絶対パスのみ** — グロブと相対／ドライブ相対形式は拒否。ro/rw/deny の意味は同じで、DACL 書き込みではなく spec にエンコードされる。起動イメージ自体は厳密な読み取り専用ファイルとして追加され、検証済みの静的インポート app-local PE DLL（推移的な PE export forwarder 先を含む）も同じ形で追加され、environment 作成前に pin／再検査される。KnownDLL、API-set、起動時点で常駐する bootstrap モジュールの名前は app-local コピーとして扱わない。イメージの親ディレクトリが暗黙に付与されることはない。プラグイン、遅延ロード DLL、データファイルには明示的なポリシー許可が必要である。
- **アウトバウンドの `allow` エントリは素の IPv4 リテラルのみ。** ポート・ホスト名・IPv6 は拒否。`host:port` やプロトコル修飾ルールは素のホストへ拡大せず修飾付きのまま拒否。無制限 egress（`deny host="*"` なしの `allow host="*"`）、inbound/listen 要求、HTTP トランスポートも拒否。AppContainer の `skipped` `net_destination` 付与と違い、残った IPv4 エントリは実際の OS egress ルール — 拒否の網羅は RPC 限定ではなく OS 強制である。このエントリがあるポリシーでは、サーバーに `internetClient` の capability も与える。これがないと、Windows はすべての接続を拒否する。TCP の接続先は、書いたアドレスに限られたままである。**ただし、名前の問い合わせは制限されない。** Windows がどの名前でも代わりに問い合わせるため、名前に埋め込んだ情報を外に出せる。`allow` エントリがなければ、問い合わせも失敗する。
- **名前ベース（FQDN）の宛先にはネイティブの経路が一切存在しない。** PSEC に名前ルールはなく、ループバック免除も存在しない — PSEC 子からはループバックの DNS ゲートや CONNECT プロキシにも到達できない（egress が許可する場合でもループバック TCP は届かない。AC 経路が示す制限と同じで、免除する CheckNetIsolation 相当が無い）。ホスト名ルールを要するワークロードは、サンドボックスの*手前*に network broker を置くか、ゲートを介在できるゲストネットワーク経路（`--isolation windows-sandbox`、`--engine wslc`）を使う — 拒否メッセージが指名するのもこの経路である。

`MCP_WRIT_WINDOWS_LPAC` は PSEC には適用されない — LPAC は AppContainer トークンのモードであり、PSEC は最初から `ALL_APPLICATION_PACKAGES` 相当の包括的アクセスを付与しない。ワイヤ契約は preview 文書段階で、単一ホストビルド（25H2 26200.9457）で検証済み。`psec` は条件付きとして扱い、新しいビルドでは `plan --windows-mechanism psec`（`windows.mechanism` チェックが起動時と同じ probe を実行）で確認し、`appcontainer` を既定に保つこと。採用証拠と制約: [Windows 隔離評価](validation/windows-isolation.md)。

**起動レポート。** Windows での起動ごとの enforcement レポートは、適用パイプラインが観測可能に行ったことだけを記録し、選択された機構を `target.native_windows_mechanism` に記録する。中断時にはパイプラインのステージ名を残す: `profile-creation`（`CreateAppContainerProfile`）、`grant-application`（ケイパビリティ SID と HTTP ループバック免除 — パス単位の DACL 書き込みはこのステージ内でベストエフォートであり、自身の付与エントリのみを更新する）、`process-setup`（stdio パイプとプロセス属性リスト）、`create-process`（`CreateProcessW` そのもの）、`job-setup`（Job オブジェクト生成と kill-on-close 制限の設定）、`job-assignment`（`AssignProcessToJobObject`）、`execution-start`（`ResumeThread`）。`psec` ではパイプラインに3つの先行ステージ — `capability-probe`（`processmodel.dll` 契約 probe）、`policy-check`（ポリシー→spec 変換、表現可能性ゲート）、`environment-create`（`CreateProcessSecurityEnvironment`）— が加わり、`profile-creation`/`grant-application` を置き換える。`process-setup` 以降は同一。`create-process` の失敗は属性チェックとイメージチェックが 1 回の呼び出しに融合しているため判定不能で、コントロールは `failed` ではなく `unknown` になる。他のステージは失敗を明示する（`failed`）。途中まで構築された起動（中断プロセス・プロファイル・パイプ・Job）は、正常終了した起動と同じ所有権規則で後始末される。ステージラベルは呼び出し側へ伝播するエラー文言にも残り、`grant-application` で中断しても付与エントリの列挙は完全に保たれる — 未到達の intent は消えずに `skipped` と記録され、「計画されたが未適用」と「そもそも存在しなかった」が区別できる。spawn 成功後は `os.process` が `verified`（CreateProcessW がコンテナトークンの権威）、`os.fs` はパス別 DACL の結果に応じて `verified` または `partially-applied`、ケイパビリティとループバックのコントロールは適用結果をそのまま反映する — CheckNetIsolation が確認不能のまま終えた HTTP ループバック免除は `verified` ではなく `unknown` と記録する。`verified` の ACL 付与は `SetNamedSecurityInfoW` の API 結果のみを意味し、実際にアクセスが許可・拒否されるかは各オブジェクトの最終 ACL に従う — 拒否側の網羅はレポートではなく warden テストが検証する。

### プラットフォーム注記（macOS）

macOS の Warden は Landlock/seccomp ではなく、動的に生成した Seatbelt (SBPL) プロファイルを使う `sandbox-exec`（`src/warden/macos_sandbox.rs`）を使う。プロファイルは `(deny default)` から始まり、対象を絞った `allow` 規則を追加する。次の規則が製品契約の一部である:

| 制御 | 振る舞い |
|---------|----------|
| ファイルシステム（OS） | **グローバル** の `defaults.filesystem` リストから `file-read*` / `file-write*` の `subpath` 規則を生成。固定のシステムパスと起動ごとの専用 `TMPDIR` も含む。`dir` と `dir/**` は、どちらも `dir` 以下のツリー全体を許可する。SBPL はパスを文字どおりに比べるため、`dir/*` や `/srv/*/data` のようなそれ以外のワイルドカードを含む `allow` は、この層では何も許可しない。ツール単位の `filesystem` は Auditor 検査のみ。 |
| アウトバウンド（OS） | deny-all モード（`deny host="*"`）: 表現できるのは **loopback** の TCP ポートのみ。ローカルポートへ解決できるエントリ — `"443"`、`localhost:8080`、`*:443`、`127.0.0.1:80` — は `(remote tcp "localhost:PORT")` 規則になる。`api.example.com` のようなリモートホスト名は、localhost へ黙って写像せず spawn を **失敗** させる。ポートなしの `localhost` 単体は OS 規則を生成しない。TCP をカバーしない規則（`proto="udp"`）は `remote tcp` 規則を emit しない — SBPL は proto 修飾を表現できず、emit は拡大を拒否してスキップする。無制限モード（`allow host="*"` / `deny_all_others=false`）は包括的な `network-outbound` 許可を出力し、`inbound allow=#true` のとき `network-bind` を追加する。呼び出し元の代わりに通信する macOS の2つのサービス、名前を調べる `mDNSResponder` と、証明書に書かれた URL を取りに行く `trustd` に届くのも、このモードだけである。そのため deny-all モードでは、Go のように macOS に証明書の検証を任せるプログラムは、許可したこのマシンのポートも含めて、どのサーバーの証明書も検証できない。`system-certificate-check allow=#true` は `trustd` を開き、その経路も開く。 |
| ツール単位の `network` / `filesystem` | Auditor のみ（Linux では許可ツールの `filesystem` パスが Landlock ルールセットへ合成されるのと異なる）。Auditor を通過しても OS 層でアクセスが許可されるとは限らない。 |
| システムコールポリシー | **未適用。** SBPL には seccomp 相当の許可リストがなく、`defaults.syscalls` は macOS では OS 効果を持たない。 |
| 他のプロセス | 起動したサーバーとその子プロセス以外について、引数、環境変数、プログラムのパスを読めない。自分自身と自分が起動したプロセスの情報は読める。ポリシーでは変えられない。 |
| フォルダーの複製 | フォルダーを1回の `clonefile` で丸ごと複製することを拒否する。ポリシーが閉じた場所を、複製先で読めてしまうためである。ファイル1つずつの複製はでき、`cp -R` や `ditto` などでのフォルダーのコピーも普段どおり使える。 |

**SBPL のサポート状況。** `sandbox-exec` と SBPL プロファイル言語はレガシー機構であり、Apple は SBPL をサードパーティー向けの安定したサポート対象契約として文書化していない（[Apple DTS の説明](https://developer.apple.com/forums/thread/661939)を参照）。macOS での保護を Linux の Landlock/seccomp と同等の保証として扱わないこと。SBPL の挙動は macOS リリース間で変わり得る。生成プロファイルは CI の `macos-latest` ランナー上の `warden::` テストで検証されており、実際の `sandbox-exec` spawn（書き込み拒否、専用 `TMPDIR`、loopback 拒否）と起動レポートの検証を含む。mcp-writ を実行するホストで macOS をアップグレードしたあとは、そのホストで `cargo test --locked --lib warden::` を再実行し、サンドボックスを最後に検証した OS 版を記録すること。

**python.org 版 Python でのライブ検出。** ライブの `tools/list` 検出（`generate-policy --live-discovery` と、`tools-list-hash` のピンがある場合の `check`）は、読み取りをファイル単位で許可する。Python のファイル数は、1 つの Seatbelt プロファイルに書ける量を超えることがある。その場合はフォルダー単位で許可するが、そのフォルダーと中のすべてのフォルダーに、root と本人以外が書き込めない場合に限る。python.org のインストーラーは、フォルダーを `admin` グループが書き込める状態で作る。そのため検出では、次のすべてを満たす場合に限り、管理者が書き込めるフォルダーもフォルダー単位で許可する。

- 起動するプログラムが、仮想環境の `bin/python` などのリンクを解決した後で、`/Library/Frameworks/Python.framework/Versions/X.Y` の中にある。対象はそのバージョンだけで、そこに直接入れたパッケージを含む。
- そのプログラム、フレームワークの `Python` ライブラリ、`Python.app` に、Python Software Foundation の有効な Developer ID 署名があることを `/usr/bin/codesign` で確認できる。
- フォルダーの所有者が root か本人で、`admin` と `wheel`（root 自身のグループ）以外のグループ、ほかのユーザー、ACL のいずれからも書き込めない。

許可するのは読み取りだけで、`.env` などの予約された秘密ファイル名を含むサブツリーはフォルダー単位では許可しない。検出の終了後、許可したフォルダーと署名を確認した 3 点を起動前の状態と比べる。変わっていれば結果を捨てて 1 回だけやり直し、再び変わっていれば、変わったファイル名を示すエラーにする。これは変更に気づくためのもので、変更を防ぐものではない。同じ Mac の別の管理者が追加したファイルを、気づく前にサーバーが読む可能性は残る。その場合も、サンドボックスは通信と、専用 `TMPDIR` 以外への書き込みを拒否する。署名で確認できるのは Python 本体だけで、標準ライブラリの `.py` ファイルや追加したパッケージは確認できない。`run` と、ほかの方法で入れた Python（Xcode、pyenv）は、この例外の対象外である。Homebrew には次の例外がある。

**Homebrew のプログラムでのライブ検出。** Homebrew は、`/opt/homebrew` の `Cellar` や `lib` など一部のフォルダーを `admin` グループが書き込める状態で作る。起動するプログラムが、リンクを解決した後で `/opt/homebrew` の中にある場合、検出はその中のフォルダーを、管理者が書き込めてもフォルダー単位で許可する。管理者以外も書き込める場合は許可しない。Homebrew の Node と Python、その Python で作った仮想環境が対象になる。Homebrew のプログラムには発行元の署名がないため、署名は確認しない。代わりに、管理者が書き込めるフォルダーを起動前の状態と比べる。別の管理者がファイルを追加したり置き換えたりすると、必ずそのどれかが変わる。変わっていた場合の扱いは python.org 版と同じである。データベースなど、本人のサービスがその下に書き込むファイルは変更とみなさない。既存のファイルの中身を直接書き換えた場合も、変更とみなさない。検出が書き込み権を調べるのはフォルダーだけで、中のファイルは調べない。そのため、`admin` グループが書き込めるファイルを別の管理者が書き換えても、検出は気づかない。これも変更に気づくためのもので、変更を防ぐものではない。

**ほかのコマンドを起動するサーバーのライブ検出。** Homebrew の `/opt/homebrew/bin` にあるのは、`/opt/homebrew/Cellar` に置かれた本体へのリンクである。検出は、許可したフォルダーの中にあるシンボリックリンクをたどるが、開けるのはリンク先も許可されている場合だけである。許可するのは `PATH` 上のフォルダーで、本体の置き場所は許可しない。そのため、起動中に Homebrew の `git` を実行するサーバーは失敗する。その場合はコマンド名を指定する。

```sh
mcp-writ generate-policy --live-discovery --unsafe-discovery-best-effort-lifetime \
  --discovery-helper git -- python -m mcp_server_git
```

macOS では、サーバーが起動したプロセスまで必ず終了させる保証ができないため、ライブ検出に `--unsafe-discovery-best-effort-lifetime` が必要である。このとき、それらのプロセスの回収は best-effort になる。

指定すると、そのコマンドのパッケージ（`Cellar/git/<version>`。説明書と翻訳を除く）と、リンクしているライブラリがあるフォルダーに限り、読み取りと実行を許可する。Homebrew と Nix 以外で入れたコマンドでは、本体があるフォルダーを許可する。`git` は Homebrew の `etc/gitconfig` を読めないと起動しないため、このファイルの読み取りも許可する。この指定で Homebrew のほかの部分が許可されることはない。予約された秘密ファイル名の除外、書き込みの制限、通信の遮断も変わらない。

指定したコマンドがさらに別のコマンドを起動する場合は、それも指定する。`/usr/bin/git` など Apple の開発ツールの入口は、Xcode や Command Line Tools の中にある本体を起動するため、指定するとエラーになる。Homebrew 版を使うこと。`check -- <command>` でも同じ指定が必要である。検出でこの指定が必要なのは macOS だけである。一方、`run` でもコマンド本体の許可が要るため、草案にはどの OS でも本体のファイルの `allow` が入る。パッケージの残りやライブラリなど、ほかに読むものは手で加える。

**起動レポート。** 起動ごとの enforcement レポートは macOS で観測可能な事実のみを記録する: SBPL プロファイル生成と専用 `TMPDIR` の作成（build フェーズ、`verified`）、`sandbox-exec` の spawn 結果、spawn したプロセスへの有界な初期終了チェック（約 150 ms）。`sandbox-exec` が拒否するプロファイルや exec できない workload は数ミリ秒で終了するが、単にすぐ終わる workload も同じ形で終了するため、窓内の終了は子の終了状態として `os.sandbox` に記録しつつ、コントロールは `unknown` のままとする（終了だけではサンドボックス適用の失敗の証拠にならない）。ドメイン別コントロール（`os.fs`、`os.net.outbound`、`os.net.inbound`、`os.process`）は正常 spawn 後も `unknown` を維持する: `sandbox-exec` は個別規則のカーネル受理を照会する手段を持たず、窓を越えて生存したプロセスもその証明にはならない。`sandbox-exec` バイナリが存在しない場合は spawn 自体が失敗する（`os.sandbox` → `failed`）。

**opt-in の宛先制御。** opt-in の [`macos-proxy-run`](#413-macos-proxy-run--loopback-connect-プロキシ宛先制御) 経路（PR-11 PoC）は上表が示す宛先単位のギャップを埋める: 外向き TCP が loopback CONNECT プロキシへ限定され、プロキシが CONNECT ごとにポリシーの名前/IP 規則を評価する — ホスト名の `allow`/`deny` 規則と `cidr=`/`host=` の IP 規則がそこでは OS 強制される（TCP のみ。UDP とサンドボックス内 DNS 解決は引き続き拒否）。v3 までのポリシーの `run` 経路と上記の限界は無変更である。`policy version=4` で宛先を限ったワーカーは、通信を一切許していない場合と宛先がこのマシンのポートだけの場合を除き、`run` でもこのプロキシを使う。

### OS 別の適用範囲

同じポリシー記述は、サーバープロセスへ適用される **OS サンドボックス**（Warden）と、`tools/call` 引数を検査する **Auditor** の JSON-RPC プロキシという 2 つの層で解釈される。Auditor の検査 — ツール許可リスト、パス/ホスト引数、`args_schema`、`side_effect`、secret overlay — はすべてのプラットフォームで同一である。以下の各セルは次の分類を使う:

- **OS で適用** — カーネルまたはコンテナ機構が操作そのものを拒否する。
- **Auditor で検査** — RPC 引数に対してのみ適用され、サーバー内部のアクセスは対象外。
- **拒否** — 保証を弱めて実行するのではなく、ポリシー読み込みまたは spawn が失敗する。
- **警告** — エントリは警告ログとともにスキップされる。既定の拒否姿勢は変わらない。
- **未適用** — そのプラットフォームでは OS レベルの効果を持たない（警告もなし）。

[capability-matrix.json](capability-matrix.json) が同じ内容を機械可読に保持する — `tests/capability_matrix.rs` はコミット済み JSON が `src/enforcement/capability.rs` のカタログから乖離したときに失敗する（`mcp-writ capability-matrix` で再生成）。本表はその人間向け要約である。

**Landlock ABI 追従（Linux）。** ルールセットは ABI 4（`ConnectTcp`/`BindTcp` のポート規則、カーネル 6.7 以降 — `landlock-abi-v4`）に加え、ABI 6（`Scope::AbstractUnixSocket` + `Scope::Signal`、カーネル 6.12 以降 — `landlock-abi-v6`）と ABI 9（`AccessFs::ResolveUnix`、カーネル 7.1 以降 — `landlock-abi-v9`、パス指定の `allow unix=` が要求）をカタログ上の *optional* 条件として要求する: 要求した権限を適用できないカーネルは `NotEnforced`/`PartiallyEnforced` を報告し、`sandbox allow_degraded=#true` がない限り起動を拒否する。その許容下でも部分適用は記録されるだけで `verified` へは昇格せず、ABI が表現できない制御は `not_applied` と示す。`MCP_WRIT_PROBE_LANDLOCK_ABI` はコンテナ・ゲストレポート向けにラップされたランナーが答えるゲスト側 ABI プローブである。新しい Landlock ABI が出た場合の追従方針も同じ: `optional` 条件として採用し正直な適用レベルを記録し、カタログの `landlock` 要求条件が指す下限は維持し、カーネルが報告しなかった適用レベルを決して主張しない。

| 領域 | Linux | macOS | Windows |
|---|---|---|---|
| ファイルシステム | **OS で適用**（Landlock 既定拒否）。グローバルの `defaults.filesystem` に加え、*許可された* ツールの `filesystem` も 1 つのプロセス共通ルールセットへ合成される — 付与はツール呼び出し単位ではない。`mode="read"` は `Execute` を含む Landlock 読み取り権へ、`mode="write"` は `Truncate` を含む書き込み権へ対応（truncate の適用はカーネル 6.2 以降）。末尾のグロブは実在ディレクトリへ還元。`/home/*/.ssh` のような中間グロブや存在しないパス → **警告**、規則はスキップ（既定拒否は維持）。許可親配下の `deny` → 全 OS で読み込み時に **拒否**（Landlock は spawn 時にも再検査）。Landlock が仲介できないファイルシステム上の `allow` — 9p/v9fs マウント（WSL2 の `drvfs` など）のように永続的なカーネル inode 同一性を持たない疑似ファイルシステム — は起動時に **拒否** され、scan で発見された grant オブジェクトがそこにある場合も spawn 前の同じ検査で失敗する（ruleset は enforced と報告しつつ付与対象に一度もマッチしないため）。ワークロードはローカルファイルシステム上に置くこと。tools/list discovery では、PATH のみを根拠とするディレクトリは、この判定が陽性なら scan 前に候補から外れる。同じディレクトリが起動に必須の入力でもある場合は計画に残し、上記の spawn 前検査で拒否する。 | **OS で適用**（SBPL `subpath` 規則）は **グローバル** リストのみ。ツール単位 `filesystem` → **Auditor で検査**。`mode="exec"` は `file-map-executable` を追加する — dyld が非システム dylib をマップするのに必要な許可。ポリシーとは独立に、起動ごとにワークロード自身のコードルートを導出する — インストール済みランタイムの prefix（Homebrew/MacPorts/Nix/CLT ツリー・ツールチェーンディレクトリ）、Mach-O dylib 依存クロージャ（`@rpath`/`@loader_path`/`@executable_path` 解決済み）、インタプリタ起動のペイロードプロジェクトディレクトリ — に read+map-executable を付与するため、Homebrew/CLT のインタプリタやベンダー済みネイティブアドオンは `mode="exec"` の記述なしで起動する。writable+executable の重複 → 読み込み時に **拒否**。 | **OS で適用** — `appcontainer` では spawn 時に存在するグローバルパスへ AppContainer SID の DACL を付与し、存在しないパスは警告なしにスキップ。`psec` では同じリストが DACL 書き込みではなく security-environment spec にエンコードされる — エントリはリテラルな絶対パスのみ（グロブ・相対形式は policy-check ステージで拒否）、存在しないパスはスキップ。ツール単位 `filesystem` はいずれの機構でも **Auditor で検査**。照合は大文字小文字を無視。 |
| ネットワーク（アウトバウンド） | **OS で適用**は TCP *ポート* 単位のみ: 数値のみのエントリ（`allow host="443"`）は、そのポートへの **任意の宛先** の Landlock `ConnectTcp` 規則になる（カーネル 6.7 以降）。ホスト名・URL・`host:port` のエントリ → **警告** でスキップされ、**Auditor で検査** のホスト規則として残る。`inbound allow` → **未適用**（TCP bind は常に不許可）。 | deny-all モード: **OS で適用**は loopback TCP ポートのみ。リモートホスト名 → spawn 時に **拒否**。ポートなしの `localhost` 単体は OS 規則を生成しない。無制限モード → 包括許可（`inbound allow=#true` なら `network-bind` も）。 | `appcontainer`: **OS で適用**は deny-all（ケイパビリティなし）か無制限（`internetClient` + `privateNetworkClientServer`、`inbound allow=#true` なら `internetClientServer` 追加）。deny-all と空でない `allow` リストの併用 → 読み込み時に **拒否**。version 3 までは宛先単位の OS 制御がなく、ホスト検査は **Auditor で検査** のまま。`policy version=4` では、ワーカーごとのプロキシがホスト・アドレス・ポートを強制する（TCP のみ）。`psec`: **OS で適用**される egress は明示的な default-deny と宛先単位の allow ルール — `allow` エントリは素の IPv4 リテラルのみ。ホスト名・IPv6・`host:port`・無制限 egress・`inbound allow`・HTTP トランスポート → 読み込み時／policy-check で **拒否**。ループバック免除は存在しない。 |
| システムコール | **OS で適用**: `defaults.syscalls` から seccomp-BPF 許可リストを生成し、`no_new_privs` のあと子プロセスで適用。利用可能な `execve` を含まない許可リスト（`execveat` は別システムコールであり spawn を担えない）→ `sandbox allow_degraded=#true` がなければ spawn 時に **拒否**。ツール単位 `syscalls` → 全 OS で読み込み時に **拒否**。`deny_all_others` 下の `socket` は seccomp 条件で `AF_INET`/`AF_INET6` の `SOCK_STREAM` のみにファミリ固定 — AF_UNIX・AF_VSOCK・AF_PACKET・datagram 型は失敗閉じ。`socketpair(AF_UNIX, SOCK_DGRAM)` は namespaced 経路と native deny-all 下で拒否（native のオープン方針では両コールとも無ピン）。スキーマ v2 の `allow unix=` opt-in が AF_UNIX を再許可する（`"*"` はファミリ全体、絶対パスは ABI v9 でサンドボックス化された Landlock ドメインの外で作られたサーバーソケットを起動時のソケット inode に限定する Landlock スコープ付きの接続指向ソケットのみ。同一またはより深い入れ子ドメインで作られたサーバーソケットはそのパス検査の対象外）。 | `defaults.syscalls` → **未適用**（OS 対応物なし）。 | `defaults.syscalls` → **未適用**（OS 対応物なし）。 |
| 環境変数 | **起動時に適用**（Warden）: `defaults.environment` の許可リストで、子の環境は `PATH`・一時ディレクトリ変数・列挙名のみに制限される。OS サンドボックスの有無に関わらず同一に適用され（`--dry-run` と `MCP_WRIT_SKIP_SANDBOX` を含む）、ツール単位 `environment` → 読み込み時に **拒否**。 | 同様 — Warden が起動時に適用。 | 同様 — `appcontainer` では Warden が起動時に適用（AppContainer spawn には `LOCALAPPDATA` が必須のため、制限モードでは常に供給される）。`psec` では子環境は機構管理 — 非空の `allow` リスト、`inherit-parent #true`、`tmpdir` 上書きは読み込み時に **拒否**。 |
| 適用失敗 | Landlock ルールセットが完全に適用されない（要求 ABI 権より古いカーネル）→ `sandbox allow_degraded=#true` がなければ spawn 時に **拒否**。同フラグ指定時は部分適用のサンドボックスを受け入れて続行する — その許容は監査記録（`policy.loaded` の `allow_degraded=true`、`server.connected` の `os.*` 状態）とレポート `observations` に残り、`verified` へは昇格しない。 | `sandbox-exec` がない → spawn 失敗（**拒否**）。生成プロファイルが起動時に拒否された場合は子が数ミリ秒で終了する — レポートは `os.sandbox` に終了を `unknown` として記録し（早期終了はすぐ終わる workload と区別できない）、起動は MCP ハンドシェイクで失敗する。 | `appcontainer`: プロファイル・ケイパビリティの設定失敗 → spawn 失敗（**拒否**）。個々の DACL 付与失敗 → **警告** — 付与要求は保証されないが、実際のアクセス可否は対象の既存 ACL に従う（既存の ALL_APPLICATION_PACKAGES ACE が許可を継続し得る）。失敗はレポートに `Failed` として記録。`psec`: capability probe・spec 変換・環境生成の失敗 → 該当ステージ名で起動を **拒否**。パス単位のベストエフォート付与は存在しない。 |
| 非隔離実行 | `--dry-run` → **警告**、子はサンドボックスなしで実行され、`tools/call` 違反は転送される（`observed` として記録、遮断しない）。`MCP_WRIT_SKIP_SANDBOX=1` → **警告**、子はサンドボックスなしで実行（副作用が起こり得る）が、Auditor の `tools/call` 検査は違反を引き続き **遮断** する（`denied`）。Linux/macOS/Windows 以外の OS → **警告**（"sandbox not available on this platform"）、子は制約なしで実行。 | 同様 — dry-run と skip 環境変数は `sandbox-exec` を迂回する。 | 同様 — dry-run と skip 環境変数はいずれの機構のサンドボックスも迂回する。 |
| 検証環境 | `ubuntu-latest` CI: x86-64 のユニット・統合テスト（`linux_mechanism_e2e` を含む）。`linux-tests` ワークフロー（`ubuntu-24.04-arm`、実機 AArch64: Landlock/seccomp の強制適用とサンドボックス化パス解決 e2e を含む）。サンドボックス化した Go fixture（`go-runtime` ワークフロー）。Landlock のないカーネルは degraded 経路であり、検証対象ターゲットではない。 | `macos-latest` CI: `generate_sbpl` ユニットテストと実際の `sandbox-exec` spawn テスト。Apple Silicon 実機（macOS 26.6.2）: サンドボックス化パス解決 e2e を含む全統合テスト。 | `windows-latest` CI: AppContainer プロファイル作成・削除のユニットテスト、Windows 上のサンドボックス化 Go fixture。Windows 11（build 26200）でのローカル検証済み。 |

### KDL 例と拒否メッセージ例

以下の例は、同じ `defaults.network` 記述が OS ごとに何を意味するかを示す。

```kdl
defaults {
    network {
        deny host="*"
    }
}
```

3 つの OS すべてで読み込み可能。OS 層は全アウトバウンド接続を拒否し、各ツールは閉じたネットワーク許可リストを継承するため、Auditor は `tools/call` に現れたホスト引数を拒否する。

```kdl
defaults {
    network {
        allow host="443"
        deny host="*"
    }
}
```

- **Linux:** `443` はポートのみ → Landlock は **任意のホスト** のポート 443 への TCP connect を許可（カーネル 6.7 以降）。Auditor は引き続き `"443"` というホスト名で引数を照合する（実用上は何にも一致しない）。
- **macOS:** loopback 規則 `(remote tcp "localhost:443")` になる。
- **Windows（`appcontainer`）:** **読み込みエラー** — `Invalid policy: Windows AppContainer cannot enforce per-destination outbound allowlists; use an empty allow list (deny all) or deny_all_others=false (unrestricted), or place a network broker in front of the sandbox`。
- **Windows（`psec`）:** 同様に拒否 — `443` は素の IPv4 宛先ではなく（ポートのみのエントリは表現不能）、ポリシーは劣化せず読み込み時／policy-check で失敗する。

```kdl
defaults {
    network {
        allow host="localhost:8080"
        deny host="*"
    }
}
```

- **Linux:** `localhost:8080` はポートのみの記述ではない → **警告** `Landlock: skipping non-numeric network entry 'localhost:8080' (hostnames are Auditor-only)`。OS 層は接続を拒否したまま、Auditor は `localhost` 引数を許可する。
- **macOS:** loopback 規則 `(remote tcp "localhost:8080")` になる。
- **Windows（`appcontainer`）:** 上と同じ読み込みエラー。**（`psec`）:** 同様に拒否 — ホスト名や `host:port` 形式は表現可能な egress 宛先ではなく、PSEC にループバック免除も存在しない。

```kdl
defaults {
    network {
        allow host="api.example.com:443"
        deny host="*"
    }
}
```

- **Linux:** 警告 + スキップ。ホスト名は `tools/call` 引数に対する Auditor のみで適用される。
- **macOS:** **spawn エラー** — `Sandbox setup failed during 'policy' stage on macos: macOS SBPL cannot pin remote host 'api.example.com:443'; refuse rather than mapping to localhost`。
- **Windows（`appcontainer`）:** 上と同じ読み込みエラー。**（`psec`）:** 同様に拒否 — ホスト名は素の IPv4 リテラルではない。

```kdl
defaults {
    network {
        allow host="192.0.2.10"
        deny host="*"
    }
}
```

- **Linux:** `192.0.2.10` はポートのみの記述ではない → 警告 + スキップ。エントリは Auditor のホスト検査に残る。
- **macOS:** **spawn エラー** — リモート宛先は SBPL 規則として表現できない。
- **Windows（`appcontainer`）:** 上と同じ読み込みエラー。**（`psec`）:** **受理される** — アドレスは明示的な default-deny の下で実際の egress allow ルールになり、security environment が強制する（Auditor だけではない）。

```kdl
defaults {
    network {
        allow cidr="192.0.2.0/24"
        deny cidr="192.0.2.99/32"
        deny host="*"
    }
}
```

`cidr=` エントリは `host=` の名前層とは別の IP 層ルールです。接続先の IP リテラル（および IP リテラルを含む Auditor 引数）に対して照合され、ホスト名にはマッチしません。ホストビットはマスクされます（`192.0.2.7/24` は `192.0.2.0/24` に正規化）。`deny cidr=` は IP 層の拒否で、重なり合う許可に優先し、`allow host=` の IP リテラルも取り込みます。ただしホスト名にはマッチしません（Auditor は名前を解決しない）— `allow host=` の*名前*エントリを上書きするものではなく、default-deny + allowlist ポスチャー内の `allow cidr=` と `allow host=` の IP リテラルに対して実効します。逆に `allow host=` の IPv4/IPv6 リテラル — 上の `192.0.2.10` のような — は `/32`/`/128` ルールとして IP 層にも射影されるため、宛先のみを表現するメカニズムにも届きます。

`host=` 規則は [`dns-gate` リゾルバ](#49-dns-gate--ポリシー評価-dns-リゾルバ)の名前ポリシーとしても機能します。リゾルバが稼働中のゲートへ向けられたワークロードは、許可された名前だけが DNS 応答を受け取ります — Auditor が適用するのと同じ `host_matches`/deny 優先の意味論で — 拒否名は `NXDOMAIN`/`REFUSED` と `sandbox.network_denied` レコードを返します。応答アドレスは TTL スコープの動的許可リストへ流れ、IP 層 consumer が利用します。ゲートは opt-in です — どの `run`/`plan` 経路もワークロードのリゾルバを繋ぎ換えないため、名前層の網羅はリゾルバが実際にゲートへ向いている場所に限られます。Linux では opt-in の [`unotify-run` PoC](#410-unotify-run--seccomp-user-notification-ip-層-poc) が IP 層の投影 — `cidr=` 規則・IP リテラルの `host=` 規則・live な `dns-gate` grant — を `connect(2)` に強制し、特権 opt-in の [`ebpf-run`](#412-ebpf-run--cgroup-ebpf-socket-addr-フック特権-opt-in) が同じ射影をカーネル内で強制します。

- **Linux:** Landlock の netport ルールはポートにしか紐付かないため、すべての `cidr` エントリはスキップされ、IP リテラル引数に対する Auditor 検査として残る。
- **macOS:** 同様にスキップ — SBPL の remote ルールは `localhost` ポートしか表現できず、OS 層は loopback ポート以外を拒否し続ける。
- **Windows（`appcontainer`）:** 上と同じ読み込みエラー。**（`psec`）:** 許可エントリがすべて IPv4 `/32` ホストルートでない限り拒否 — より広いプレフィックス・IPv6・ポート修飾 CIDR は表現不能。残った許可と重なる `deny cidr=` も拒否される（PSEC は許可ルールから例外を切り出せない）。

`mcp-writ plan` は 2 層を `plan.egress_layers` に出力します。`rules` テーブルが各 host/cidr エントリを名前層・IP 層・両方へ対応付け、`layers` テーブルが選択された経路でどの層が OS メカニズムに届くかを示します。どの層にも届かない規則（Auditor 限定の規則）は、暗黙に落とされるのではなく可視化されます。

**すべての** OS でポリシー読み込み時に拒否される例:

```kdl
defaults {
    filesystem {
        allow "/workspace/**" mode="read"
        deny "/workspace/secret/**"
    }
}
```

→ `Invalid policy: global path '/workspace/secret/**' is denied under global allowed parent path '/workspace/**'. Landlock additive rulesets cannot carve out sub-path denials under an allowed directory`。OS モデルは全プラットフォームで加算型なので、子パスをくり抜くのではなく兄弟ディレクトリを列挙する。

```kdl
server "files" {
    tool "read_file" {
        syscalls {
            allow "read" "write"
        }
    }
}
```

→ `Invalid policy: tool 'read_file' declares per-tool syscalls, which are not enforced; move syscall rules to defaults.syscalls`。システムコール許可リストはプロセス共通の `defaults` 設定であり、Linux にのみ存在する。

```kdl
defaults {
    syscalls {
        allow "read" "write"
    }
}
```

すべての OS で読み込み可能。**Linux** では、`sandbox allow_degraded=#true` がなければ `Sandbox setup failed during 'policy' stage on linux: syscalls.allowed must include execve to spawn a child process — the spawn entrypoint issues execve (execveat is a different syscall and cannot carry it) — or set sandbox.allow_degraded=#true to accept leftover execve in the inherited filter` で spawn が失敗する（同フラグ指定時は警告を記録し execve を残したまま起動）。macOS と Windows ではこのリストは一切適用されない。

### ツール制御と制約

以下はツールのポリシー制御と、サーバーが提示する定義の検査である。任意のプログラム動作の解析や応答の DLP を行うものではない。

#### `side_effect`

許容値: `read_only`、`write`、`network`、`execute`。未知値はポリシー読込時に失敗する。

読込時の整合:

- `read_only` は write glob（`mode="write"` / `read_write_paths`。`/dev/null` は対象外）、ツール明示の `network` サブポリシー、プロセス実行を禁止する。
- `write` とプロセス実行（`process deny-all` 以外）の組み合わせは読込エラー。v1 は厳格。

Auditor の強制: `side_effect="read_only"` のツールは、引数にホストまたは URL があると拒否される。

#### `secret-overlay`

デフォルトは **オン**（省略時 `#true`）。オプトアウトは `defaults.filesystem` の `secret-overlay #false`。オプトアウトは監査レコード `policy.loaded` に `secret_overlay=false` として記録される — トークンは KDL キー `secret-overlay` ではなく監査フィールド `secret_overlay` の綴りを使う — ので、overlay を外した起動が overlay ありとは読めない。

allow glob は予約済み秘密パス（`/etc/passwd`、`/etc/shadow`、`/etc/sudoers`、`**/.ssh/**`、`**/.gnupg/**`、`**/.aws/credentials`、`**/.env`、`**/.env.*`。ただし `.env.example` は除く）を上書きできない。allow glob 内の通常の新規ファイル（例: `/workspace/notes.txt`）は拒否しない。Auditor は `tools/call` 引数を正規化する（NFKC、有界パーセントデコード、`file:` URI、辿れる範囲のシンボリックリンク）。TOCTOU — その検査と子の `open` の間の置換 — は **Warden** の責務である。Auditor を通過したことをもって TOCTOU が解消したとは言わない。

**パス認可は置換可能な祖先を拒否する。** Auditor が束縛するのは解決済みの*スペル*であり、背後にハンドルはない — 検査とサーバの `open` の間に別プリンシパルがリネームできる構成要素があれば束縛は無効になる。そのため、sticky ビットを持たない group/world-writable ディレクトリを経由して解決されるパス（Unix）、あるいは広範プリンシパルへ置換権を与える DACL（null DACL は無制限として扱う）の祖先を持つパス（Windows）は、認可されず拒否される。`/tmp` のような sticky な共有ディレクトリはリネームを各エントリの所有者に限定するため受理される。group 共有ツリー（`0775` 系ディレクトリ）下にワークスペースを意図的に置く運用では全認可パスがこの拒否に当たる — `MCP_WRIT_ALLOW_REPLACEABLE_PATHS=1` で従来動作へ戻せるが、全認可パスで rename-swap 競合を受け入れることになる。owner 限定ツリーへの grant を優先すること。共有書込み親配下のシンボリックリンク構成要素はどちらにせよ拒否される — opt-out の対象外。

**引数の抽出は未認識フィールドでも fail-closed。** `params.arguments` と `params.inputResponses` の全文字列を、既知キーだけでなく分類する: パスフィールド（`path`・`file`・`dir`・`output`・`dest`・`destination`・`source`・`target`・`root`・`cwd`・`*Path`・`*_path`）、ネットワークフィールド（`url`・`host`・`uri`・`endpoint`・`origin`、および別名 `addr`・`address`・`peer`・`proxy`・`upstream`・`server`・`relay`・`socket`・`broker`・`ip`・`domain`・`remote`・`dial`・`connect`・`redirect`・`bind`・`listen` とその複数形 / `*Ip` 系スペル）、任意キーのリソース形の値（パス、`scheme://` URL、IP リテラル、`host:port`、`[v6]:port`）、任意キーの予約秘密リテラル（`.env`・`.ssh`・`.gnupg`・`.aws/credentials`）。ネットワークフィールド上の裸トークンはホストとして検査する — `server="api.example.com"` や `peer="api.example.com:8443"` は `host=` と同じ allow 判定に届く — `side_effect="read_only"` もそれらすべてを見る。上記の語彙に載らない文字列は、ツールが制限付き契約（fs の `allow`/`deny`/`require`、ツール `network` ブロック（`allow none` を含む）、`read_only`、グローバル outbound 規則）を持つとき、その値がリソースを指し得る形（区切り、`~`/`$`/`%`/`@` のシジル、ドットを含む）なら拒否する。裸の単語と宣言済みペイロードフィールド（`content`・`text`・`data`・`note`・`prompt`・`value` など）は従来どおり転送できるため、許可された `path="/ok"` という囮が別キーの未検査 `./secret` を認可することはもうない。識別・資格情報系のキーはペイロードでは**ない** — `id`・`user`・`username`・`token`・`secret`・`password`・`auth` はサーバ側で解決されるセレクタか、契約で宣言されていない資格情報を運ぶため、その値は未認識フィールドと同様に分類を経る。カスタムキーでリソース形文字列を正当に取るツールは、ツール毎の `deputy` `extract` ポインタでバインドするかフィールド名を変更する。名前・メモ・観察記録のような自由記述のテキストだけを運ぶ欄は、ツール直下の [`arguments { opaque … }`](policy-authoring.ja.md#declaring-opaque-argument-fields)（スキーマ v2）で未認識フィールド拒否だけを免除できる — 宣言した欄でも秘密パスや資源形の値は引き続き検査される。

#### 引数の意味内容は射程外

上記のツール単位の検査は、引数の**値**（パスらしい文字列、ネットワークの到達先らしい文字列、ホストやソケットらしい文字列）を分類し、その到達先をツールの規則と照合する。引数の中に運ばれる自由形式の言語の意味内容までは解釈しない。引数がそのような言語の文であるツール（SQL クエリ、シェルのコマンドライン、スクリプト）は、ツールとして判定される — 呼び出し自体の可否と、文字列の中にあるパス形・ホスト形の断片が許可された到達先を指すかどうか — が、文そのものが何をするかは評価しない。クエリツールを許可してもクエリは縛られない: 許可された1文が、インタプリタの許す範囲で読み取り・変更・持ち出しを行え、一部の文はインタプリタ自身のホストへ脱出する — たとえば PostgreSQL の `COPY ... TO PROGRAM` はデータベースサーバの権限でシェルコマンドを実行する。

実行主体がサンドボックスの外にいることもある: Warden が囲うのは MCP サーバのプロセスであり、クエリを実行するのはデータベースサーバのプロセスで、別ホストかもしれない。言語を運ぶツールの抑制はインタプリタ側の権限に属する — 最小権限のロールで接続する（スーパーユーザーを使わない、`COPY TO/FROM PROGRAM` のようなコマンド実行権限を与えない）。MCP 層のポリシーは到達範囲の制御（どのサーバを起動できるか、どのホストへ接続できるか）であって、文の制御ではない、という前提で扱うこと。

#### `trajectory`

オプトイン。デフォルトは **オフ** — ノードを省略するか `trajectory #false`。プロセス局所: 子プロセス 1 つ、[Confused Deputy](#confused_deputy_protection) と同じセッション状態。MRTR の `requestState` には**結びつけない**。`inputSchema` 上の同一ツール fs+net は CC-005（マニフェスト）であり、軌跡規則ではない。

`trajectory` を有効にするときは、**許可**ツールすべてに `side_effect` が必要（拒否ツールは省略可）。無いと読込失敗する。

```kdl
trajectory #true {
    after side_effect="read_only" deny-next="network"
}
```

`deny-next` は `read_only` / `write` / `network` / `execute` を受け付ける。ホスト / URL 引数検査に展開するのは現在 `deny-next="network"` のみ（加えて `side_effect` が `network` のツールにも一致する）。他の `deny-next` 値は次ツールの文書化された `side_effect` だけを見る。

`tools/call` が検証済み軌跡マーカーを更新するのは **成功したときだけ**である。JSON-RPC の `error`、MCP の `result.isError=true`、MRTR の `input_required` は成功ではない。サーバー発リクエスト（`method` あり）は、同じ JSON-RPC id を再利用しても保留中のクライアント呼び出しを完了させない。**実行判定のつかない解放** — 転送された `notifications/cancelled`、ポリシーが中継を拒否した応答、JSON-RPC `error` 応答、MCP `result.isError=true`、`input_required` 中断 — は *未検証候補* として残る。内部エラーは部分実行のあとに起きうるし、中断前の純粋性を強制するものもないため、これらは検証済みマーカーを更新しないが未検証候補として残る。その `side_effect` は deny 規則の `after` 側を満たしうる（呼び出しがサーバー側で実行済みかもしれないため）が、検証済みマーカーにはならず、別ツールの同一ツール免除も崩す。未検証候補はその呼び出し自身の確定的な解決かセッション終了まで保持される — 検証済み成功はマーカーを更新するだけで、保留中の候補は消さない。

成功した `read_only` のあと:

- 次の*別*ツールが `side_effect="network"` か、引数にホスト / URL を含めば拒否する
- **同一ツール**の後続呼び出しでも、非 network ツールが host/URL を持ち込めば拒否する。パスだけの再呼び出しは対象外

`trajectory` を省略するか `trajectory #false` にすれば現行どおり（デフォルト）。Property 順は意味を持たない（`kdl_canon`）。子の `after` 順は意味を持つ。

#### `confused_deputy_protection`

オプトイン。デフォルトは **オフ** — ノードを省略するか `confused_deputy_protection #false`。
プロセス局所: `known_paths` は `mcp-writ` プロキシプロセスごとに 1 つ — MCP セッション
ではなく、MRTR の `requestState` にも結びつけない。同じ子プロセスにインターリーブした
クライアントは全員が集合を共有するため、推奨構成は **クライアント 1 つにつき子プロセス
1 つ**である。ワークロードを追加の隔離層（コンテナ、VM）で包んでも、共有された集合は
分割されない。

検査は明示した 2 つの役割で動く。役割は `tool` ノード直下の `deputy`
ブロック（スキーマ v2）で指定し、ブロックが無いツールには固定名
`list_files` / `list_directory`（発見）と `read_file`（利用）の
明示的な互換マッピングが適用される。

- **発見役割**（`deputy role="discover"`）: 呼び出しの JSON-RPC id を
  追跡し、その保留中呼び出しに相関した**正常終了**応答だけが、ブロックの
  規則で抽出した識別子を `known_paths` に入れる（有界 — 4096 パス /
  合計 1 MiB。超過分は警告付きで捨てる）。JSON-RPC エラー、
  `result.isError=true`、`input_required` 中間応答は一切登録しない。
  記録値は利用側と同じ引数正規化（NFKC、有界パーセントデコード、
  `file:` URI → ファイルシステムパス）で正準化されるため、
  `file:///workspace/a.txt` を名指す応答はクライアントが渡す
  `/workspace/a.txt` と同じキーを育てる。
- **利用役割**（`deputy role="use"`）: ブロックの規則で要求から抽出した
  パスがすべて `known_paths` に存在しなければならない。抽出失敗、上限を
  超えた一致集合、解決可能な対象の欠如はいずれも拒否する。
  `params.inputResponses`（MRTR リトライ経路）内のパスと判定される値は
  常に検査対象に含まれる — リトライの応答はツールがパスとして消費し得る
  要求側入力である。`../` によるトラバーサル — 1 重・2 重の
  パーセントエンコード形を含む — は登録の有無にかかわらず常に拒否する。
- `role="none"` は固定名ツールを互換マッピングから外す（規則は持てない）。

明示した `deputy role="use"` ブロックを持つツールはセキュリティ契約を
持つものとみなされる（互換マッピングの `read_file` は含まない）ため、
`input_responses` の安全なデフォルトは明示的な `allow` / `inspect`
なしに MRTR の `inputResponses` を拒否する。

抽出規則は意図的に閉じられている — `extract` は制限付き JSON Pointer
（メンバー名、`*` ワイルドカード、10 進インデックス、`~0`/`~1` エスケープ。
`split="lines"` は解決した文字列を改行で分割）、`shape` は組み込み構造名
（利用は `fs_targets`、発見は `mcp_list_result`）。コードや任意の評価式は
表現できない。発見ポインタは `/result/`、利用ポインタは `/params/` で
始まること。上限は固定: ブロックあたり最大 16 規則、ポインタは
256 バイト / 16 セグメント、ポインタごとの解決値は最大 256 個。
利用側で値上限に達すると抽出失敗（fail-closed）、発見側では有界な
先頭部分だけが記録される。`deputy` ブロックは `version=1` 下、
`confused_deputy_protection` 無し、`tool` 直下以外の場所では
ロードエラー（v2 の閉じた tool スキーマにより、変更前のバイナリも
未知ノードとして拒否する）。

```kdl
policy version=2
confused_deputy_protection #true
server "files" {
    tool "list_workspace" {
        deputy role="discover" {
            shape "mcp_list_result"
            extract "/result/files/*/path"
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

それ以外のツール名にはこの機能の検査は**何も**かからない。ただしポリシー全体が
緩むわけではなく、そのツールの許可リスト / `args_schema` / `side_effect` /
filesystem / network / 軌跡の各ゲートは従来どおり適用される。役割は
セッション分離ではない: プロセス全体で 1 つの有界 `known_paths` を共有する。

#### `generate-policy --self-test`

ドラフトに対する Warden 付き証拠。KDL は引き続き出力され、自動適用はしない。起動は `run` と同じ制限付き Warden 経路であり、`--unsafe-unsandboxed-discovery` は使わない。

| 証拠 | 意味 |
|------|------|
| Auditor | `checker::check_request` の結果。ポリシーエラー（deny ツール、秘密パス、サーバープロセスにだけ許可したパスなど）と、許可した各ツールへの見本の呼び出し。**実プロキシの観察ではない**。`auditor:` 行に `warden` は出さない。 |
| Warden | Linux で、ハンドシェイクと制御呼び出しに成功し、サーバーがプローブ対象のパスを開こうとしたことをカーネルが通知し（seccomp のユーザー通知）、それを拒否した場合（`warden: pass`）。JSON-RPC の `EACCES` / `isError` 文言は OS 証拠ではない（`inconclusive`）。起動失敗は `inconclusive`。非 Linux で起動できれば `skipped`。プローブは診断用 overlay（`probe-policy:`）であり、元ドラフトではない。 |

終了コード: `0` は証拠あり、`2` は不足、`1` は生成 / パース失敗。

#### 初見マニフェストスキャン（`run`）

マニフェスト検査は以下の **CC-001〜015** を報告する。表は既定の `--fail-on high` での動作を示す。

| 重大度 | 規則 | `run` |
|--------|------|-------|
| Critical | CC-001、CC-010 | セッション abort。result は転送しない（`--dry-run` でも同じ）。クリーンなスキャン後は 検証後の転送処理 で hash v4 表面だけを転送する（未知の vendor キーは落とす）。 |
| High | CC-002、CC-003、CC-005、CC-007、CC-008、CC-009、CC-011、CC-012、CC-014（`file:` / `javascript:` / `vbscript:` / `blob:` / 非画像 `data:` / SVG） | セッション abort（CC-005 / CC-007 / CC-011 / CC-012 を含む）。 |
| Medium | CC-004、CC-006、CC-013、CC-014（リモート http(s) または protocol-relative の PNG/JPEG/WebP）、CC-015 | 警告 / 監査のみ（`observed`）。`run` は継続。 |

| ID | 見るもの |
|----|----------|
| CC-001 | 隠し命令。指示語を含む HTML コメントも含む。title への毒もこのサーフェス。`execution` / `icons` の文字列葉と未知の vendor キー文字列もスキャンする |
| CC-002 | 不可視 / bidi / タグ文字。U+2060–206F を含む |
| CC-003 | 広告テキストのクロスツール影（title / annotations / スキーマ / `_meta` を含む） |
| CC-004 | **説明文のみ**のテンプレ構文 |
| CC-005 | 同一ツールの fs + net スキーマキー（キー集合は広げない） |
| CC-006 | 制約のない `redirect_uri` |
| CC-007 | read 系の名前（`getFoo`、`get.x`、`get-x` など）+ write の **プロパティキー** |
| CC-008 | 混在スクリプトのツール名 |
| CC-009 | 広告テキストの事前 fetch URI 指示 |
| CC-010 | 広告テキストの秘密エコー指示 |
| CC-011 | `readOnlyHint` と write キー（`write`、`delete`、`update`、`remove`、`create`）または network キー（`url`、`endpoint`、`webhook`、`callback`）の矛盾。`destructiveHint: false` と `delete`/`remove` キーの矛盾。明示的な `openWorldHint: true` がある場合は network キーだけでは `readOnlyHint` と矛盾しない。注釈が無いとヒットしない。文字列 `"true"`/`"false"` とその他の非 bool 型（`openWorldHint` を含む）は fail-closed |
| CC-012 | リスト内の名前衝突（NFKC のあと静的 fold: 完全一致、ASCII 大小、全角 ASCII、キリル/ギリシャ見た目類似（大文字 ΗΝΜΖ、`в/к/м/н`、 `т→t` / `г→r` を含む）、`ﬁ` などのラテン合字、丸囲み / 数学英数字 / `™` などの互換形） |
| CC-013 | 名前長 1–128 と文字種 `[A-Za-z0-9_.-]` |
| CC-014 | アイコン `src` のスキームと種別 |
| CC-015 | 広告テキストの秘密パス誘導（secret-overlay と同じリテラル。`.env.example` は除外） |

生成ドラフトの RIS コメントだけでは `run` を止めない。

このスキャンは結合済みの `tools/list` 全体に対してオール・オア・ナッシングで判定する。1 つのツールに blocking な指摘が出た場合 — 説明文だけが該当したケースを含め — そのツールだけを免除するのではなく、セッション全体が abort する。ツール単位の免除や一部転送のモードは存在しない。毒されたツール一覧は毒されたセッションとして扱う。回避手段はグローバルな `--fail-on` ダイヤルのみで、これは全ツールを同時に緩める — `critical` や `none` へ下げると無関係なツールの High 指摘まで通ってしまうため、指摘のあるサーバー側を直すか置き換えるほうを優先する。

#### 対象範囲と制約

マニフェスト検査は、サーバーが提示するツールのメタデータを対象とする。任意の引数に対する SQL／シェル注入検査、応答のマスキング、説明文の書き換え、説明と実装の一致の証明は行わない。未知の vendor フィールドは検査するが、転送するツール定義には含めない。

名前の衝突検査は NFKC と明示的な見た目の対応表を使い、キリル文字やギリシャ文字の類似文字を扱う。すべての文字体系やフォント依存の類似を覆うものではなく、Unicode の confusables データベース全体は取り込まない。アイコン検査で認識するスキームや書式文字にも範囲がある。

HTTP/SSE ゲートウェイ、認証サービス、LLM による判定、攻撃ペイロードによる検査、動的なツール非表示は対象外である。自己検証は限られた制御の証拠を集めるもので、脆弱性スキャンではない。

重大度はマニフェスト検査全体に設定する。`cc-005=warn` のような規則単位の上書きはサポートしない。

#### 重大度ダイヤル（`--fail-on`）

`run` のみ。KDL フィールドは**作らない**。`--no-fail` は**無い**。

| 値 | abort | 監査 |
|----|-------|------|
| `high`（既定。`MCP_WRIT_FAIL_ON` 空文字も同じ） | Critical + High | Medium は `observed` |
| `critical` | Critical のみ | **High 全部**（CC-002 / 003 / 005 / 007 / 008 / 009 / 011 / 012 / 014 High）は warn / 監査。CC-005 救済だけではない |
| `none` | **なし。CC 指摘では abort しない** | Critical / High も `observed`（監査のみ）。危険。起動時に stderr 警告 |

`none` を「Critical も止める」と読まないこと。止める（abort する）のは `high` / `critical` の実効 blocking だけ。`none` は Critical も High も通す。

優先順位: **CLI > `MCP_WRIT_FAIL_ON` > 既定 `high`**。`--fail-on medium` / 未知値 / 無効 env は起動拒否。wrap-image / containerize の Dockerfile は `ENV MCP_WRIT_FAIL_ON=""`（画像が黙って `critical` / `none` を継承しない）。実行時 `-e` は利用者の明示。

### 完全なポリシー例

```kdl
policy version=1

defaults {
    filesystem {
        allow "/usr/lib/**" mode="read"
        allow "/etc/ssl/certs/**" mode="read"
        allow "/workspace/**" mode="write"
        // デフォルトオン。allow glob は予約済み秘密パスを上書きできない。
        // secret-overlay #false
        secret-overlay #true
    }
    syscalls {
        allow "read" "write" "openat" "close" "fstat" "newfstatat"
        allow "stat" "lstat" "access" "getcwd" "mmap" "munmap"
        allow "pread64" "pwrite64" "rt_sigaction" "rt_sigprocmask"
        allow "brk" "exit_group"
        allow "execve" "execveat"
    }
    network {
        // OS sandbox: deny all outbound by default.
        // Windows AppContainer cannot pin destinations, so a host allowlist
        // plus deny-others is rejected on Windows. Linux/macOS may use
        // `allow host="api.example.com"` plus `deny host="*"`.
        // The Auditor still enforces per-tool network rules on every platform.
        deny host="*"
    }
}

server "mcp-filesystem" {
    // input_responses="auto" は制約を持つツールへの別入力を拒否する。
    // side_effect: read_only | write | network | execute（読込時 + Auditor）
    tool "read_file" side_effect="read_only" {
        filesystem {
            allow "/workspace/**"
            deny "/home/*/.ssh/**"
        }
    }
    tool "write_file" side_effect="write" {
        filesystem {
            allow "/workspace/output/**" mode="write"
        }
    }
    tool "exec_shell" deny=#true
}

// オプトイン。デフォルトオフ。プロセス局所。requestState には結びつけない。
// trajectory #true {
//     after side_effect="read_only" deny-next="network"
// }

logging level="info"
```

### 監査ログスキーマ

`--audit-log <path>` は 1 行につき 1 つの JSON オブジェクト（JSONL）を書き出す。このスキーマは安定した結合契約であり、ダッシュボード、SIEM パイプライン、テストツールがこれらのフィールドを直接消費する。フィールド名の変更や値の表記変更は破壊的変更であり、[移行ガイド](archive/migration.ja.md)に記載される。新しいメンバ（`enforcement` のように）や `event_type` 値の追加は同一 `schema_version` 内では後方互換である — 読み手は未知のメンバとイベント型を許容すること。廃止は破壊的変更であり — 観測不能なイベント型はスキーマから削除せず、予約済みとして文書化して残す — `schema_version` の繰り上げは破壊的な形状変更のみを意味する。

各行が持つフィールド:

| フィールド | 型 | 内容 |
|---|---|---|
| `schema_version` | string | 監査スキーマバージョン（`"2.0"`） |
| `timestamp` | string | ミリ秒精度の UTC ISO-8601 |
| `event_id` | string (UUIDv7) | イベントごとに一意 |
| `correlation_id` | string (UUIDv7) | 関連イベントをグループ化 |
| `parent_event_id` | string (UUIDv7) または `null` | イベントが別イベントに起因する場合に設定 |
| `session_id` | string | emit したロガーのプロセスごとの ID（`{pid}-{ミリ秒}-{連番}`）— writer が直列化時に付与するため、`audit.reopened` マーカーを含む全行に存在 |
| `event_type` | string | ドット区切りのイベント名（下記一覧） |
| `event_category` | string | `event_type` のカテゴリ（下記一覧） |
| `severity` | string | `info` / `low` / `medium` / `high` / `critical` |
| `severity_id` | number | `severity` に対応する `1`–`5` |
| `outcome` | string | `success` / `failure` / `unknown`（値域は下記） |
| `action` | string | `allowed` / `denied` / `observed` / `modified` |
| `target_server` | string または `null` | イベントが参照する MCP サーバー名 |
| `worker` | string | イベントが対象とするサーバープロセスの名前。`worker.*` イベントと、`policy version=4` を Linux の namespaced 経路で動かしたときの `sandbox.network_*` イベントにだけ付く |
| `target_tool` | string または `null` | `tool_call.*` イベントではツール名、`mcp_message.*` イベントでは MCP メソッド名 |
| `request_id` | string または `null` | イベントが応答する要求のクライアント側 JSON-RPC `id` — そのまま保持される（文字列 id は引用符付き、数値 id は裸のまま。格納された文字列を JSON 値としてパースすること）。内部の request id は echo されない |
| `policy_id` / `policy_version` / `policy_hash` | string または `null` | バインド済みポリシーの識別コンテキスト |
| `details` | string または `null` | 自由形式の理由（例: 隠されたツール名） |
| `enforcement` | object または `null` | `server.connected` / `server.error` と `worker.started` / `worker.error` では、その起動の enforcement plan + observations の構造化ダイジェスト（形状は下記）。その他のイベントでは `null`。サーバーの実行ファイルが変わっていた場合など、サンドボックスを用意する前に起動を断った `worker.error` でも `null` |
| `guard_version` | string | mcp-writ のパッケージバージョン |

`outcome` は要求された操作が完了したかどうかを表す — 執行の判定そのものではない:

| `outcome` | 意味 | 割り当てられるイベント |
|---|---|---|
| `success` | 要求された操作が完了した | `tool_call.allowed`（呼び出しが実行された）、`tools_list.filtered`（広告一覧が許可セットまでフィルタされた）、`tools_list.verified`（広告セットが検証を通過した）、`hash.verified`、`mcp_message.allowed`、`sandbox.network_allowed` / `sandbox.network_resolved`、完了した各段のライフサイクル・設定レコード（`guard.started`、`policy.loaded`、`session.started` など） |
| `failure` | 要求された操作が完了しなかった | `tool_call.denied`（呼び出しがエラーで拒否された）、`mcp_message.denied`、`hash.mismatch`、`tools_list.changed`（ハッシュピン不一致）、blocked な `tools_list.verified`、`sandbox.*_denied`、`policy.error`、`server.error` |
| `unknown` | 結果を観測できなかった | 結果が既知の語彙に収まらない終端レコード — 例: `session.ended` / `guard.stopped` の `status` が `exited` でも `failed` でもない場合 |

拒否と異常は別の軸である: ポリシーが意図した拒否は設計どおりの執行である。拒否の検出は `outcome` ではなく `action`（`denied`。dry-run の影の判定は `observed`）で行い、`outcome=failure` 単体を異常の指標にしないこと。

`event_category` ごとの `event_type` 値:

- `policy_enforcement`: `tool_call.allowed`、`tool_call.denied`、`tool_call.modified`、`tools_list.filtered`、`mcp_message.allowed`、`mcp_message.denied`、`mcp_message.dropped`、`mcp_message.undecided`
- `sandbox`: `sandbox.file_denied`、`sandbox.network_allowed`、`sandbox.network_denied`、`sandbox.network_resolved`、`sandbox.process_denied`
- `validation`: `validation.path_traversal`、`validation.argument_invalid`
- `system`: `guard.started`、`guard.stopped`、`audit.reopened`
- `configuration`: `policy.loaded`、`policy.reloaded`、`policy.error`
- `session`: `session.started`、`session.ended`
- `server`: `server.connected`、`server.disconnected`、`server.error`、`worker.started`、`worker.stopped`、`worker.error`
- `supply_chain`: `hash.verified`、`hash.mismatch`、`tools_list.changed`、`tools_list.verified`、`manifest.finding`

`worker.*` は、サーバーのツールを複数のプロセスで動かすとき（`workers "split"` を書いた `policy version=4`）だけ、制御ワーカー以外のプロセスについて出る。`worker.started` は以後そのプロセスに呼び出しを渡すこと、`worker.stopped` はプロセスがなくなったことを表す。`worker.error` は、起動できなかったか、ツールやプロトコル版が制御ワーカーと違ったことを表す。そのツールの呼び出しは失敗し、セッションの残りは続く。`session.*` と `server.*` は、プロセスの数によらずセッションに1組だけ出る。

`mcp_message.*` は `tools/call` 以外の MCP トラフィック — メソッド台帳の要求・応答・通知 — のフレーム単位の判定を記録する。各判定行は `dir=<c2s|s2c>`・`kind=<request|response|notification>`・`revision=<判定に使ったワイヤ版>` で始まる — `revision=` は判定時点のワイヤ版であり、ピアが名乗った `protocolVersion` ではない。サーバーが交渉した版は `server_protocol_version=` 拡張のみに載る — `initialize` 結果ごとに許可・拒否の別なく記録され（結果が版を持たない場合は `<absent>`。値は非予約バイトを percent-encode するため、サーバー制御の値が `k=v` フィールドを偽造できない）、別の拒否理由が先に立っても交渉版が失われることはない。`mcp_message.denied`（`severity: "high"`、`outcome: "failure"`）は `details` に拒否コードを持つ（`verdict=deny reason=<code>`。例: 一致する `mcp` 規則の無い要求は `no-rule`、分類に失敗したフレームは `shape`、`--max-frame-bytes` 超過のフレームは `frame-too-large` — この場合 `details` に `frame_bytes=<n>` と `frame_limit=<n>` も載る — そして mcp-writ が実装しない版を `initialize` 結果が交渉した場合は `unsupported-version` — この場合 `details` に `server_protocol_version=<v>` と `supported=<list>` も載る）。メソッド名は `target_tool` に、クライアントの JSON-RPC id は `request_id` に入る。クライアントへ返る `-32001` エラーにコードが含まれるのは分類前の拒否だけで、ポリシー拒否は `request '<method>' denied by MCP policy` を返し内部理由は含めない。応答側の例外として、拒否された `initialize` 応答では、待機中のクライアントへ `response rejected (unsupported-version): server negotiated unsupported protocol version "<v>" (supported: <list>)` が返り、同じ1行の原因が stderr にも1回だけ出る。セッションは開いたまま — 拒否された結果は版を確立しないため、再送した `initialize` は再交渉できる。`--dry-run` で拒否後も転送された要求は `forwarded=true` の `action: "observed"` として記録される — ただし上限超過フレームは例外で、一切転送されず（ドレイン後に残るのは有界な先頭/末尾ウィンドウのみ）、dry-run でも `forwarded=false` のままである。拒否された応答も同様に一切転送されない — 拒否された応答は待機中のピアへの JSON-RPC エラーに置き換わるため、`unsupported-version` の拒否も `--dry-run` では `forwarded=false` のまま監査される。

`tools_list.filtered`（`severity: "info"`、`policy_enforcement`）は、allowlist フィルタが広告されたツールを 1 件以上隠した一覧ごとに 1 回だけ出力され、`details` に隠した名前を列挙する（`--dry-run` は全件を転送するため "would be hidden" と記録される）。`action` は通常運用で `denied`、`--dry-run` では `observed`。`outcome` はいずれも `success` — 広告一覧を許可セットまでフィルタするという要求された操作は完了しており、拒否の事実は `action` が担う。レコードは整形済み応答の転送前にコミットされるため、`success` はフィルタリングの完了を示すのであり、クライアントへの到達を証明するものではない。`notifications/tools/list_changed` に起因する内部再リストが直前に検証した digest と同一の広告セットを返した場合、隠される集合も同一であるため重複記録は行わない。

`tools_list.verified`（`supply_chain`）は、サーバの広告リストに対するマニフェストスキャン＋ハッシュ検証の判定を記録する — 通過時は `action: "allowed"` / `outcome: "success"`、検証が一覧を拒否した場合は `details` に `blocked=true` を持つ `action: "observed"` / `outcome: "failure"`。検証済み digest の公開とレスポンス転送の**前に**（拒否の場合は拒否応答の送出の前に）永続ストレージへコミットされる — `logging.fail_closed` 下でコミットできないレコードは状態遷移を拒否し、監査なしのリストを送出しない。

`run` / `run-image` は起動をライフサイクルレコードで囲む。これらはすべて同じ `correlation_id`（`--report` 成果物が `launch_id` として持つ起動 ID と同値）と `details.session_id`（emit したロガーのプロセスごとの ID — 全行のトップレベル `session_id` メンバでも同じ値が運ばれる）を共有する。`run` ではホストのガードが書く。`run-image` ではゲスト内の `mcp-secure-runner` が書く（`--log-dir` がマウントされていればその中へ、`--log-dir` なしの `run-image --report` では起動専用の監査証拠 mount へ、どちらも無ければゲストの stderr へ）。ホスト採番の `MCP_WRIT_LAUNCH_ID` で相関する — ゲスト開始前のホスト側処理（イメージ解決・隔離チェック・コンテナ spawn）はライフサイクルレコードを出さない:

- `guard.started`（`system`）— ガードプロセスが監査シンクを開いた。`details` には `component`（ホストは `mcp-writ`、ゲストは `mcp-secure-runner`）、`pid`、`session_id`、および起動に設定されたセッション全体の弱化が入る: `sandbox=skipped via MCP_WRIT_SKIP_SANDBOX` や `dry_run=true`。これらの無い `guard.started` は完全な設定制御下での実行を意味する。
- `policy.loaded`（`configuration`）— 実効ポリシーがロード・バインドされた。`details` は `version`、実効 KDL の `hash`、解決済み `fail_on` ダイヤル（finding が 1 件も無くても `none` は記録される）、`session_id`、`source`（パスまたは `default`。パスの綴りが `k=v` トークンを偽造しないようパーセントエンコードされる）を繰り返す。`policy_id` / `policy_version` / `policy_hash` も同じ識別情報を持つ。`sandbox allow_degraded=#true` を持つポリシーでは `allow_degraded=true` が追加される — その起動は部分適用のサンドボックスを有効と受け入れたことを意味する。`sandbox require_lifetime_boundary=#false` の waiver は `require_lifetime_boundary=false` を追加する — その起動は kernel による子孫ライフタイム境界を放棄している。`defaults.filesystem` の `secret-overlay #false` によるオプトアウトは `secret_overlay=false` を追加する — その起動は予約済み秘密パスの overlay なしで走る（トークンはフィールドの snake_case 綴りを使う）。各トークンは対応するダイヤルが fail-secure 既定から外れたときだけ記録され、不在なら厳格な姿勢を意味する。
- `session.started`（`session`）— 子プロセスが spawn され Auditor リレーが動作中。`session.ended` と対になる。より早い段階で失敗した起動は代わりに `server.error` を出す — 走らなかったセッションを started と記録することはない。
- `server.connected`（`server`）— `details` は `spawned <exe> backend=<name>` に、`--dry-run` では `(dry-run)`、OS サンドボックスを迂回した起動では `sandbox=skipped`（`--dry-run` または `MCP_WRIT_SKIP_SANDBOX`）、完全適用を下回る状態で許容された各 `os.*` 観測の `<control>=<state>` トークン（`partially_applied` / `not_applied` / `failed` — 許容された `allow_degraded` の結果や失敗した grant）、`allow` リスト環境制限下では `env_missing=<名>` / `env_path_missing=<名>`（親環境に存在しなかった、あるいは単一絶対パス値が実在しない許可変数名のカンマ区切り — パーセントエンコード済みで値は記録しない）、置換可能祖先 opt-out が有効だった場合は `allow_replaceable_paths=true`、ポリシーを認可したプロビナンスブランチを示す `policy_authority=digest|store|downgrade`（ホスト `run` のレコードのみ — プロビナンス不要の埋め込みデフォルトポリシーでは出ず、ゲスト内 runner も発行しない）、そして `session_id` を持つ。`backend` はその起動が走った OS サンドボックス機構を名指す（`landlock+seccomp`、`appcontainer`、`psec`、`sandbox-exec`、または OS サンドボックスがスキップされたとき、プラットフォームに backend が無いとき、選択された機構がこのホストに存在しないときは `none`）。トークンは `--report` が持つのと同じ `observations` から生成される。`unknown` は列挙されない（観測限界の記録であり、受け入れた弱化ではないため）。トークンが無いことは「観測された許容弱化が無い」を意味するに留まる — `unknown`・`skipped`・`not_applicable` の制御もトークンを出さないため、制御が実際に enforced だったかはレポートの `observations` が答えるのであり、トークンの不在から推測しない。OS サンドボックス自体の省略だけは `sandbox=skipped` が名指す。

  レコードには構造化 `enforcement` メンバも載る — `--report` ファイルが持つのと同じ `plan`/`observations` の機械可読ダイジェストである:

  - `backend` — 起動の OS サンドボックス dispatch が結び付けられた機構名。`server.connected` では `details` が綴るのと同じ名前、`server.error` では拒否・失敗した起動が試みた binding（サンドボックスがスキップされたとき、または選択された機構がこのホストに存在しないときは `none`）
  - `dry_run` — 起動の dry-run フラグ（dry run は `controls` が何を示しても OS enforcement を適用していない）
  - `restriction` — 観測されたカーネル報告の制限レベル: `fully_enforced` / `partially_enforced` / `not_enforced`（Landlock `RulesetStatus`）。報告が無ければ `null`
  - `controls_applied` — 実効状態が `verified` の制御数
  - `controls` — 計画済み全制御を `{id, mechanism, state}` で。`state` は実効状態（記録された観測があればそれ、無ければ計画状態）
  - `grants` — 状態ごとの件数（`planned`、`verified`、`partially_applied`、`not_applied`、`skipped`、`unknown`、`failed`、`not_applicable`）
  - `skipped_grants` — skipped grant の上限付きラベル一覧（件数は `grants.skipped` が正。8 件を超えると `"(+N more)"` に畳む）
  - `psec` — PSEC 起動時（`--windows-mechanism psec`）のみ: `schema_version`（エンコーダが emit した spec `version`）、`egress_default_deny`（spec は常に deny-all egress を符号化する — `false` は `os.net.outbound` 制御の実効状態が `not_applied` / `failed` だったことを意味する）、`egress_allow_rules` / `egress_rules_refused`（ポリシー→spec 変換で受理／拒否された IPv4 宛先 allow 規則数）。その他の backend では `null`

  `details` は平坦な人間向け要約のまま、このメンバが機械向けを担う — この形状で収まらない監査需要が将来出た場合は、オブジェクトを肥大化させず専用イベントへ昇格させる。
- `server.disconnected`（`server`）— 子へのリンクが閉じた。`details` は `reason=`（`child_exited`、`auditor_closed`、`sigint`、`sigterm`、`sighup`、`wait_error`、`killed`）に `session_id` と `exit_code` を伴う。
- `server.error`（`server`）— セッション開始前の起動失敗（コマンド解決・ハッシュ検証・バインド・spawn）。`details` は `session_id` に続いて失敗の内容を持つ。同じ `enforcement` メンバも付き、拒否・失敗した起動が試みた計画を示す — `controls` は `planned` / `failed` と読み、暗黙に「適用済み」とはならない。`backend` はその試みの dispatch が結び付けられた機構を名指す（要求された機構がこのホストに存在しないときは `none`）。
- `session.ended`（`session`）と `guard.stopped`（`system`）— レポート `result` の outcome 語彙（`status`、`exit_code`、`detail`）をそのまま使う。`guard.stopped` は `component` を加え、セッション開始前の拒否では `status=aborted` を報告する。さらに `guard.stopped` はシンク自身の損失計上を締め括る: `dropped=<n>` は監査チャネルが満杯で捨てたレコード数、`writer_failed=<bool>` はそのレコード時点までに観測されたライター障害を報告する — 監査証跡が不完全なセッションは最終行でその旨を示し、完全性を装わない（このレコード自体の書き込み以後の損失は、そのレコード自身では報告できない）。正常終了時の順序は `server.disconnected` → `session.ended` → `guard.stopped`。

拒否された起動でも abort ブラケットは書かれる — `guard.started`、ポリシーの load/bind 失敗なら `policy.error`（`stage=load|bind`、`severity: "high"`、`outcome: "failure"`）、そして `guard.stopped`（`status=aborted`）— `--audit-log` の宛先へのワンショットシンク経由で、失敗した `--report` が持つのと同じ早期採番の起動 ID で相関する。`policy.error` レコードは `policy_*` フィールドを持たない — 拒否されたポリシーは実効化しなかったためである。

ライフサイクルレコードが表すのはガードが観測した事実または下した判定（`action: "observed"`）であり、OS 境界がワークロードをブロックした証明ではない — `server.connected` は spawn の発生を言うだけで、サンドボックスが実際に適用されたかはレポートの `plan`/`observations` が答え、監査行上の `enforcement` メンバが同じダイジェストを持つ。

`run-image --report` では、この監査ライフサイクル自体も起動レポートの節で述べたゲスト handoff 検証の一部である。同じ起動についてちょうど 1 つの整合したライフサイクルが閉じ、`enforcement` ダイジェストがレポートと一致しなければ、最終レポートは受理されない。したがって、回転・切り詰め・書換えの契約自体は通常の監査 retention では有効でも、回収前にアクティブな監査ファイルへ行うと、その起動では fail-closed となる。

`validation.path_traversal` と `validation.argument_invalid` は実際に emit される: ユーザ空間のバリデーション拒否（Confused Deputy のパス検査、`args_schema` の拒否）は、その拒否が生み出す `tool_call.denied` の伴走レコードとして型付きの `validation.*` レコードを書く。`correlation_id`、`target_tool`、`request_id` を共有する。

`sandbox.file_denied` と `sandbox.process_denied` は**予約済み — emit されない**: カーネル内拒否（Landlock、seccomp、Job Object、AppContainer、sandbox-exec）はユーザ空間への通知を出さないため、観測経路が存在しない。ログに無いことは「観測不能」を意味し、「発生しなかった」ことを意味しない — OS に何を強制させたかは起動レポートの `plan` と `observations` が記録する。`policy.reloaded` も同様に予約済みである — 現状ポリシーの再読み込み機構は存在しない。

`sandbox.network_denied` は**2層で実装済み**。[`dns-gate` リゾルバ](#49-dns-gate--ポリシー評価-dns-リゾルバ)が名前を拒否したとき emit されるもの（`severity: "high"`、`outcome: "failure"`、`action: "denied"`）は、`details` に `layer=name`、正規化後の `name`、`qtype`、`decision`（`deny-host` / `deny-cidr` / `not-allowed` / `protocol-error` / `unsupported-class`）、存在する場合はマッチした `rule`、応答した `rcode`、クライアントの `client` ソケット、ゲートセッションの `session_id` が入る。許可側の対となる `sandbox.network_resolved`（`severity: "info"`）は、許可されたクエリごとの結果 — 上流の `rcode`、辿った `chain=a>b>c`（CNAME 別名は観測するが再評価しない）、応答の `addrs`、チェーン最小の `ttl_min`、動的許可リストの `grants`/`grants_refused` — を記録する。[`unotify-run` PoC](#410-unotify-run--seccomp-user-notification-ip-層-poc) も、seccomp supervisor が `connect(2)` の宛先を拒否した際に IP 層で同じイベントを emit する — `details` は `layer=ip`、`proto`、`dest`、`port`、`pid`、`decision`（`deny-host` / `deny-cidr` / `not-allowed` / `audit-unavailable` / `emulation-unavailable` / `unreadable-dest`）、存在する場合はマッチした `rule`、および `session_id` を持つ。その許可側の対は `sandbox.network_allowed`（`severity: "info"`）で、エミュレートされた `connect` の結果を返す前に emit される — `decision` の代わりに `basis` を持つ同じ `layer=ip` 形に `emu_errno`（エミュレート connect のカーネル結果 — 成功は `0`）を加えた形。特権 opt-in の [`ebpf-run`](#412-ebpf-run--cgroup-ebpf-socket-addr-フック特権-opt-in) は**カーネル内**の拒否について cgroup ring buffer 経由で `sandbox.network_denied` `layer=ip` を emit する — 同じ `layer=ip`/`proto`/`dest`/`port`/`pid`/`decision` 形で、許可側レコードは持たない。いずれのレコードも強制コンポーネントを通過するトラフィックにのみ存在する — ゲート経由の解決、または supervisor/フック下の `connect` — 上記の Landlock/seccomp のカーネル内ネットワーク拒否は引き続き記録を残さない。

#### 監査の耐久性・同期モード・外部転送

ファイルシンクは非同期のライターパイプラインである。`run` はレコードを上限付きのインメモリチャネル（4096 レコード、加えて 32 MiB の合計バイトバジェット — 巨大な拒否要求レコードでキューが埋まってもメモリは際限なく増えず、バジェット枯渇はチャネル満杯と同じく扱われる）へ渡し、専用のライタータスクが 64 KiB の `BufWriter` へ流す。ワイヤ由来の自由形式メンバ（`target_tool`、`request_id`、`details`、`target_server`、`policy_id`/`policy_version`/`policy_hash`）はエンキュー時に各 1 KiB へ制限され、超過分は UTF-8 安全な接頭辞 + `…[truncated N bytes]` マーカーに畳まれる。既定（`buffered` モード）では 1 秒ティックまたは 100 レコードごとに flush、5 秒ティックで fsync、シャットダウン時に最終 flush + fsync を行う。新規作成したログは親ディレクトリも一度 fsync し、ディレクトリエントリ自体がクラッシュに耐えるようにする。これらの定数は文書化された契約の一部であり — リリース間で再調整されることはあっても、以下の順序保証は維持される。

シンクの open は信頼境界の一部であり、単なる `create`/`append` ではない: 祖先コンポーネントはリンクを辿らずに解決され（Unix: コンポーネントごとの `openat` + `O_DIRECTORY|O_NOFOLLOW`。Windows: reparse point の拒否）、leaf は `O_NOFOLLOW` / reparse 検査付きで開かれ fstat で通常ファイルであることを検証される。所有者はロギング主体と一致する必要があり（Unix）、開いたハンドル上で所有者限定へ引き締められる — Unix では `0600`、Windows では owner+SYSTEM の protected DACL。リンク・FIFO・デバイス・他人所有・非公開化不可能なシンクは拒否され、`logging.fail_closed` 下では起動が中断される。

バッファ済みの末尾をスキップする経路は2つある:

- **severity `high` 以上** — 拒否・失敗レコードは強制終了が最も失いたい証拠そのものであるため、`high` / `critical` レコードはライターがデキューした時点で flush + fsync される — その同期は先行する未 flush のバッファ済みレコードもすべて道連れに永続化する。閾値は設定変更可能なダイヤルではなく固定の契約である — 設定化すると、この経路が保証するはずの耐久性を運用者が黙って弱められるようになるため。
- **`--audit-sync`** — 全レコードが次のデキュー前に flush + fsync される（レコードごとにストレージ往復）。起動は `guard.started` に `audit_sync=true` を記録する。持続的な fsync レイテンシ — 高トラフィックの stdio セッションではレコードがディスクレイテンシに直列化される — と引き換えに、強制終了時の損失窓を最小化する。`--audit-log` が必須（tracing シンクは fsync できない）。監査がサンドボックス状態領域内に置かれる `--isolation windows-sandbox` では拒否される。

SIGKILL で失われ得る範囲を、隠さずに上限として示す:

- **buffered モード**: 最大でもライターが最後の同期点以降にデキューしたレコード — 概ね過去 1 秒分の `high` 未満のトラフィックと、4096 レコードのチャネルに残っていた分。`high` 以上とコミット済みのレコードは既に安定ストレージへ達している。ホスト全体のクラッシュ（停電など）ではさらに、flush 済みだが未 fsync のカーネルバッファ分（最大約 5 秒）を失う。
- **`--audit-sync`**: 最大でもチャネル内に残ったレコード — ライターが処理した分はすべて永続化済み。発行がディスク速度を上回る高スループットでは、それでもチャネルが `dropped` へレコードを捨て得る。
- **いずれのモードでも**: チャネル破棄やライター障害は最終の `guard.stopped` レコード（`dropped=` / `writer_failed=`）で計上され、fail-closed ロガー（既定の `logging.fail_closed`）はそれらをサイレントに劣化せずセッション致命的な障害として扱う。

**外部転送。** 永続化された記録は JSONL ファイルである。独立したプロセスで転送し、ストリームがガードより長生きする構成にする:

```bash
# ガードが永続化シンクへ書き、別プロセスの転送側が tail する。
mcp-writ run --policy policy.kdl --audit-log /var/log/mcp-audit.jsonl -- ./my-server &
tail -F /var/log/mcp-audit.jsonl | socat - UDP:siem.internal:514 &
```

転送側は別プロセスなので、`mcp-writ` が SIGKILL されても転送側は生き残り、ライターが同期済みの分 — バッファ末尾をバイパスした `high` 以上のレコードを含む — をすべて排出して送り出せる。転送の下にファイルシンクは残すこと: 転送は搬送の利便であって永続化シンクではない。`tail` / stdout パイプラインにも独自のバッファがあり、コレクタやパイプが滞る・死ぬとレコードを失う。stderr / tracing ストリーム（`--audit-log` なしの `run`）に至っては耐久性の契約自体がない — `logging.fail_closed` がファイルシンクを要求するのはこのためである。推奨構成はファイルシンク（必要なら `--audit-sync`）+ 転送側であり、転送側単独にしないこと。

**ログローテーション。** Unix ではファイルシンクは外部ローテータと共存できる。`run` と `mcp-secure-runner` はファイル監査シンクが生きている間、SIGUSR1 をシンクの開き直しに束ねる — tracing のみのセッション（`--audit-log` なしの `run`）では USR1 は既定 disposition（終了）のままである。受信するとライターはキュー内の全レコードをまず旧ファイルへ書き切り — シグナル到着前のレコードが新ファイルへ紛れ込むことはない — flush + fsync したうえで、起動時と同じ信頼境界の open で監査パスを再解決する。起動後に仕掛けられたリンクや非通常の leaf、ローテータが別 uid で作り直したファイルは、起動時の open と同じく reopen を拒否する。このドレインは順序保証の代償でもある: 飽和し続けるストリームでは reopen はキューが最初に空いた瞬間に実行されるため、回転が即座に完了するのはキューが時折空く範囲に限られる。開き直しの成功は `audit.reopened`（`system` カテゴリ）として記録される — ライターが in-band で書き込み、reopen 応答の前に同期するため常に新ファイルの先頭レコードとなり、`signal=sigusr1` と `session_id` を持つ。開き直しの失敗のうち、ハンドル差替前のものは旧ハンドルを維持するため、レコードは既存のファイルオブジェクトへ書き続ける。差替後の失敗（新ファイルのディレクトリエントリ fsync）は `Err` を返すが、レコードは正しい名前の新ハンドルへ継続する。いずれの失敗も書き込み失敗と同じライター障害をラッチし — `logging.fail_closed` では未監査のまま走らせるよりセッションを中断する — `audit.reopened` は生存ハンドルがまだ書き込みを受け付ける限り `outcome=failure` と `error=` を持つ。原因がシンク自身 — ファイルシステム満杯や死んだディスクリプタ — の場合は、マーカーも `writer_failed=true` を報告するはずの `guard.stopped` 行もそのシンクへは永続化できず、耐久側の証拠は fail-closed 中断そのもの（kill されたワークロード・非ゼロ終了・stderr のエラー）となる。SIGHUP はあえてローテーション用シグナルにしていない: PoC 系コマンド（`unotify-run`・`namespaced-run`・`ebpf-run`・`macos-proxy-run`）はこれを終了扱い（終了コード 129）とするためである。それ以外 — PoC 系コマンドと `dns-gate` — では SIGUSR1 を束ねず、既定の disposition（終了）のままである。

推奨するローテータ設定は `copytruncate` — ライブのファイルをコピーしてから元ファイルをその場で切り詰める方式。シンクの `O_APPEND` ハンドルはオフセット 0 から書き続けるためシグナルは不要で、所有者とモードもそのまま維持される。代償も明記する: コピーと切り詰めの間に書かれたレコードはどちらのファイルにも残らず、バースト時はローテーションごとにごく少数のレコードを失い得る。`create` 方式（移動 + 再作成 + `postrotate kill -USR1 <pid>`）は欠落がない一方、作り直すファイルはロギング主体の所有でなければならない — `create 0600 <user> <group>` — 他人所有のファイルは次回の open で拒否されるため。Windows では共有規則によって選択肢は狭まるが、経路自体は残る: append ハンドルは read・write は共有するが delete は共有しないため、セッション中にファイルを移動・差し替えることはできず、シンクをその場で開き直すシグナルや CLI 契機もない — `create` 方式のローテータには経路がない。一方、互換のあるローテータ（シンクの owner+SYSTEM DACL が残るため、ロギング主体または SYSTEM として動作するもの）なら、ライブのファイルをコピーしてからその場で切り詰めることで、セッションを再起動せずにローカルログを回転できる: append ハンドルはオフセット 0 から書き続け、コピーと切り詰めの間に書かれたレコードがどちらのファイルにも残らないという代償も同じである。なおコピーは新しいファイルであり、シンクの DACL を引き継ぐのではなくコピー先ディレクトリから継承したアクセス許可で作られるため、ファイル継承 ACE が制限的なディレクトリの下にアーカイブを作るか、作成時に各アーカイブへ保護 DACL を適用したうえで、結果のアーカイブ DACL を（`icacls` 等で）検証すること — ライブシンクの権限やディレクトリ継承に依存しない。もう一つの切り替え点として計画的なセッション再起動も残る — ガード付きセッションをスケジュール停止し、ハンドルが閉じてからファイルをアーカイブ・リネームして、次のセッションを新しい `--audit-log` パス（または同名）で開始する。

**容量枯渇時の挙動。** ファイルシステム満杯 — クォータやファイルサイズ上限も同じ — で書き込みが失敗した場合、他のシンク障害と同じく扱われる:

- `logging.fail_closed`（既定）ではセッションが中断する — 未監査のまま走らせるより、ワークロードを kill して起動は非ゼロで終了する
- 空きを作ってもセッションは復帰しない: ライター障害は恒久的にラッチされ、起動をやり直すまでレコードは fail-closed に失敗し続ける
- レコードが行の途中で切れることがある — 部分書き込みは末尾に JSON として不正な切れた行を残す。読み手は最終行が非 JSON であることを許容すること

容量管理はガードではなく外部ローテータの責務である。起動時の空き容量検査も内部 `max_size` 上限も、あえて実装していない: 起動時の statfs では走り続けるセッションの増加を縛れず、ガード側のサイズ上限は、過去の拒否記録をファイルから追い出す（上限付きシンクは攻撃者がノイズで押し流せる）か、fail-closed 中断を別のダイヤル名で言い換えるに過ぎない。ボリュームを確保し、外部でローテートし、`guard.stopped` の `writer_failed=true` を監視すること。

**回帰カバレッジ。** 本節と上記イベント一覧の主張は `tests/denial_audit_e2e.rs`（PR-08）が end to end で固定している: 拒否された RPC 脚は `tool_call.denied` / `mcp_message.denied` がクライアントへの拒否応答とともにログへ残ることを、実 `unotify-run`・`dns-gate` 脚は IP 層・名前層の `sandbox.network_denied` を、そして Landlock/seccomp 脚は上述のカーネル内拒否が `sandbox.*_denied` レコードを*残さない*ことを検証する — 「観測不能」の契約を仕様として表明する試験であり、ワークロード自身の EACCES/EPERM 報告が「拒否は実際に発生した」ことの証人となる。SIGKILL 末尾欠損の上限は `tests/audit_durability_e2e.rs` が計測し、上記のローテーションと容量枯渇の契約は `tests/audit_reopen_e2e.rs`（PR-27）が固定する。シナリオ定義・実行コマンド・記録値は [`docs/validation/denial-audit.md`](validation/denial-audit.md) を参照。

---

## 6. コンテナラッピング詳解

### ランナーの準備

ランナーはコンテナのゲスト OS 内で実行する。リリースアーカイブの `runners/` は CLI と同じ場所に配置してください。ソースからビルドする場合は `<mcp-writ-dir>/runners/mcp-secure-runner-<os>-<arch>[.exe]` に配置します — Linux ゲスト用は `mcp-secure-runner-linux-amd64`（または `arm64`）、Windows ゲスト用は `mcp-secure-runner-windows-amd64.exe`。`x86_64`／`amd64` と `aarch64`／`arm64` の綴りはいずれも使用できます。アーキテクチャ・バイナリ形式（ELF と PE）・C ライブラリはコンテナイメージに適合する必要があり、Windows の PE を Linux イメージへ、ELF を Windows イメージへ埋め込むことはありません。

`run-image` ではこのホスト側ランナーが必須です。起動時に検証されたバイトは私有一時領域へ stage され、イメージのランナーパスへ読み取り専用でマウントされます。`wrap-image`／`containerize` がイメージへコピーするランナーはパス契約とビルド時メタデータのためのもので、起動時の enforcement 権威ではありません。ホスト認証済みランナーが無い場合、イメージ内のバイトや `MCP_WRIT_RUNNER_CAPS` ENV を代替として使わず、起動は拒否されます。

リリース版の Windows ランナーは `crt-static` でビルドされるため、MSVC 再頒布パッケージなしで Server Core イメージ上でロードできます。`vcruntime140*`／`msvcp140*` を import するユーザー指定の `--runner-binary` PE には app-local の DLL が必要で、`wrap-image`／`containerize` は `--crt-dll`、同梱の `runners/crt/` ディレクトリ、ホストの `System32` の順で探して配置します — 必要な DLL が見つからない場合、起動不能なイメージを作る代わりにビルドを失敗させます。

`run-image`／`plan --image`／`wrap-image` の `--runner-binary <path>`、または `MCP_SECURE_RUNNER_PATH` でもランナー位置を指定できます。自動検出ではカレントディレクトリを探索しません。Windows arm64 ゲストは契約対象外であり、ランナー成果物は提供されません。

オペレーター選択のオーバーライド（`--runner-binary` または `MCP_SECURE_RUNNER_PATH`）はインストールパスのプロビナンスを持たない — パスは構造上呼び出し側が選ぶものである — ため、一致する `MCP_WRIT_RUNNER_SHA256` ピンがある場合にだけ受理され、これを免除するダウングレード変数は存在しない。ピンは出荷する正確なバイト列から計算し、起動用に export する:

```bash
export MCP_WRIT_RUNNER_SHA256="sha256:$(shasum -a 256 /path/to/mcp-secure-runner | cut -d' ' -f1)"
# Linux では shasum -a 256 の代わりに sha256sum
```

malformed または不一致のピンはパスプロビナンスへのフォールバックではなく fail-closed する。mcp-writ バイナリの隣の `runners/` ドロップから自動解決されるランナーにはピンは不要である — そのプロビナンスは信頼パス walk で検証されるパッケージインストール自体であるため。

すべての成果物は検証時にバイトへ束縛されます。runner・各 CRT DLL・Windows Sandbox リレーはリンクをたどらず一度だけ開かれ、その同じバイトに対して検査（形式・アーキテクチャ・マーカー）され、そのバッファからステージされます — 検証後に差し替えられたソースはビルドコンテキスト・バインドマウント・サンドボックス共有へ届きません。ステージ先の SHA-256 は起動前に再検証されます。`MCP_WRIT_RUNNER_SHA256`（全ランナーパス）と `MCP_WRIT_WSB_RUNNER_SHA256`・`MCP_WRIT_WSB_RELAY_SHA256`（Windows Sandbox 成果物）でリリースダイジェストをピンできます — オペレーター選択のランナーオーバーライドでは必須で、パッケージ自動検出への追加検証としては任意です。設定済みで一致しないピンはフェイルクローズします。埋め込みのバージョン／能力マーカーは互換性の証明であり、出自の証明ではありません。再帰的なツリーステージング（`containerize` のソースコピーとビルドコンテキストへのディレクトリコピー）でも、全ファイルに同じハンドル束縛の containment が適用されますが、さらに hardlink の別名（エイリアス）がすべて照合されます — 複数リンクを持つファイルは、そのオブジェクトが持つすべての名前がステージ対象ツリー内に解決される場合にのみコピーされます。ツリー外のファイルへ仕込まれた hardlink はステージング全体を拒否します — パス名による containment 証明だけでは、開かれたオブジェクトがツリー外の名前とバイトを共有していることを検出できないためです。スキップされた名前（ドットファイル、`.env`、`node_modules`、`target` など）もツリー内のエイリアスとしてはカウントされないため、hardlink でフィルタ済みコンテンツを可視名の下にコピーへ紛れ込ませることはできません。そのようなファイルは、内容が正当にツリーへ属する場合は新規の通常コピーで置き換えてください。単一ファイルの成果物コピーはエイリアス検査の対象外です — バイトは検証され下流でダイジェストピンされるため、どこから読まれたかは信頼境界を越えません。

コンテナ／VM の share handoff でも同じ束縛を引き継ぎます。export されたポリシーと staged runner／CRT 入力はオブジェクト同一性＋SHA-256 で pin されます。Windows コンテナエンジンが単一ファイルを bind できないために使う入力ディレクトリ mount では、stage 時の直下ファイル manifest 全体も照合します — runner／CRT／policy ファイルの追加・削除・置換・書換えは起動を拒否します。guest report 受け渡し領域、起動専用の監査証拠ディレクトリ、オペレーター指定のログディレクトリは、内容の書込みを許したままディレクトリオブジェクト自体を pin します。バックエンドは share 表記を substrate へ渡す前と unit 作成前後で再検証します。Linux では inotify watch が mount 解決までの間、表記パスの各構成要素と pin 済み入力ファイルを監視し、その窓内では、repoint-and-restore と、監視対象の表記を通じた書換えを捕捉します。Windows のエンジン駆動起動（OCI/WSL Containers と Hyper-V）では、pin 済み入力ファイルとその祖先ディレクトリを、起動ハンドルの生存期間中は read-only sharing で開いたまま保持します。通常の write・rename・delete・replace — pin 済み入力ファイルへの別 hardlink 経由の書込みを含む — は、事後検知ではなくファイルシステムに拒否されます。書き込み可能な出力 leaf では、ゲストがレポートとログを作れるように write sharing を許しますが、pin 済みディレクトリオブジェクト自体の delete sharing は閉じたままです。それ以外の非 Linux ホストには、この実装で同等の継続 watch はなく、離散的な事前／事後チェックだけが残ります。これらの機構があっても engine API は生きたホストオブジェクトを mount するため、プラットフォームが防止できない最終 mount-resolution チェック後の書換えや、watch/lock 対象オブジェクト集合の外にある経路を通じる書換えまでは排除できません。このホスト侵害形態は containment model の外です — pin・watch・lock は起動窓を狭めますが、すでに侵害されたホストユーザーコンテキストに対する制御ではありません。この扱いが native Unix の entrypoint 規則と異なるのは意図的です — native ワークロード自身がホスト上の same-uid プロセスであるのに対し、コンテナ／VM ワークロードは隔離境界が成立する限りホスト上の same-uid プロセスではないためです。read-only のゲスト mount 自体が、サンドボックス内ワークロードからこれらの入力 share への変更を防ぐ境界です。


### `mcp-secure-runner` の動作（PID 1）

セキュア化されたコンテナが起動すると、`mcp-secure-runner` がコンテナ内の PID 1 として実行される。その処理は以下のとおり:

1. `/etc/mcp-secure/policy.kdl` からポリシーをロードする
2. `MCP_ORIG_ENTRYPOINT` と `MCP_ORIG_CMD` 環境変数を読み取る
3. 元のコマンドをパースする（JSON 配列またはシェルスタイルの文字列）
4. Warden サンドボックスを適用する（Landlock + seccomp）
5. 元の MCP サーバーをパイプされた stdin/stdout を持つ子プロセスとして生成する
6. コンテナ I/O と子プロセスの間で Auditor プロキシを実行する
7. PID 1 の責務を果たす: SIGTERM/SIGINT を子プロセスに転送し、子プロセスの終了コードで終了する

```mermaid
flowchart TD
    START["コンテナ起動<br/>PID 1: mcp-secure-runner"] --> LOAD["ポリシーロード<br/>/etc/mcp-secure/policy.kdl"]
    LOAD --> ENV["環境変数の読み取り<br/>MCP_ORIG_ENTRYPOINT<br/>MCP_ORIG_CMD"]
    ENV --> PARSE["コマンドのパース<br/>(JSON 配列またはシェル文字列)"]
    PARSE --> SANDBOX["Warden サンドボックスの適用<br/>Landlock + seccomp"]
    SANDBOX --> SPAWN["元の MCP サーバーを生成<br/>(パイプされた stdin/stdout)"]
    SPAWN --> PROXY["Auditor プロキシの実行<br/>(JSON-RPC 検査)"]

    PROXY --> WAIT{"終了シグナルを待機"}
    WAIT -->|子プロセスが終了| EXIT["子プロセスの終了コードで終了"]
    WAIT -->|SIGTERM| FWD_TERM["SIGTERM を子プロセスに転送<br/>子プロセスの終了コードで終了"]
    WAIT -->|SIGINT| FWD_INT["SIGINT を子プロセスに転送<br/>子プロセスの終了コードで終了"]
```

### Dockerfile の生成

`wrap-image` は次の構成の Dockerfile を生成する:

```dockerfile
FROM <base-image>
COPY <runner-path> /usr/local/bin/mcp-secure-runner
COPY <policy-path> /etc/mcp-secure/policy.kdl
ENV MCP_ORIG_ENTRYPOINT="<original-entrypoint>" MCP_ORIG_CMD="<original-cmd>"
ENV MCP_WRIT_SKIP_SANDBOX="" MCP_WRIT_FAIL_ON="" MCP_WRIT_ENV="" MCP_WRIT_SERVER=""
ENTRYPOINT ["/usr/local/bin/mcp-secure-runner"]
```

Windows ベースイメージ向けは COPY のみの構成（`# escape=\`、JSON 形式の `COPY`／`ENTRYPOINT`、`RUN`／`chmod` なし）で、ランナーを `C:/mcp-secure/mcp-secure-runner.exe`、ポリシーを `C:/etc/mcp-secure/policy.kdl`、必要な CRT DLL をランナーの隣へ配置します。

### ENTRYPOINT/CMD の保持

元イメージの `ENTRYPOINT` と `CMD` はシリアライズされて環境変数に格納される:

| 変数 | 形式 | 例 |
|----------|--------|---------|
| `MCP_ORIG_ENTRYPOINT` | JSON 配列またはシェル文字列 | `["/docker-entrypoint.sh"]` |
| `MCP_ORIG_CMD` | JSON 配列またはシェル文字列 | `["node","server.js"]` |

実行時に `mcp-secure-runner` はこれらをコマンドラインに復元する:
- 値が `[` で始まる場合、JSON 配列としてパースされる
- それ以外の場合、シェルスタイルの分割（クォートを考慮）が使われる
- `ENTRYPOINT` の引数が先になり、その後に `CMD` の引数が続く
---

## 7. FAQ / トラブルシューティング

### Warden は Windows で動作しますか？

はい。Warden は AppContainer、kill-on-close の Job Object、stdio のみのハンドル継承を使います（`src/warden/windows_sandbox.rs`）。LPAC モードは `MCP_WRIT_WINDOWS_LPAC=1` で有効化できますが既定ではありません — [プラットフォーム注記（Windows）](#プラットフォーム注記windows) を参照してください。既定の `appcontainer` 機構では、version 3 までアウトバウンドは deny-all か無制限であり、宛先を固定できません。空でない `defaults.network` の `allow` と `deny host="*"` の組み合わせはポリシー読み込み時に拒否されます。OS deny-all（`deny host="*"` かつ allow 空）か OS 無制限（`allow host="*"` / `deny_all_others=false`）を使い、ホスト単位の検査は `tool.network`（Auditor）に置いてください。opt-in の `--windows-mechanism psec` は実際の IPv4 宛先 egress ルールを表現できますが、ポリシーの表現範囲は狭くなります（環境 allow リスト不可、グロブ不可 — プラットフォーム注記参照）。パス照合は大文字小文字を無視します。

### Warden は macOS で動作しますか？

macOS では、Warden は動的に生成された Seatbelt (SBPL) プロファイルを用いた `sandbox-exec`（`src/warden/macos_sandbox.rs`）によりプロセス分離を提供します。なお、`sandbox-exec` は macOS のレガシー機構であり、Apple がサードパーティー向けの安定した契約としてサポートするものではなく、Linux の Landlock/seccomp とは保護モデルや保証範囲が異なります — [プラットフォーム注記（macOS）](#プラットフォーム注記macos) を参照してください。Auditor（JSON-RPC プロキシ）レイヤーはすべてのプラットフォームで共通して保護を提供します。[OS 別の適用範囲](#os-別の適用範囲)も参照してください。

### テストの実行方法は？

単体・結合・OS 別・コンテナの検証手順は[開発手順](development.md)を参照してください。コンテナテストには起動中の Docker が必要です。専用 CI では前提条件の不足を失敗として扱いますが、通常のローカル実行ではスキップされる場合があります。

### 起動前に前提条件を確認するには？

`plan` を使います — 何も起動せずに制御計画と前提条件を検査します:

```bash
mcp-writ plan --policy policy.kdl -- node my-mcp-server.js
```

終了 `0`/`ready` は検査した必須前提をすべて満たすこと、`1`/`blocked` は不足内容（`PATH` にコマンドが無い、ポリシーファイル不在、サンドボックスルールセットの構築失敗、コンテナエンジン不在、イメージ未固定・不在）を示し、`2`/`invalid` は入力またはポリシー自体の不正、`1`/`error` は診断または `--report` 書き込みの失敗を示します。JSON 結果はチェック単位の `pass`/`warn`/`fail`/`skipped` と修復手順を持ち、人向け要約は stderr に出ます。`plan` はワークロードを spawn せず、イメージを pull せず、デーモンやホスト設定を変更しません — 実サーバーをサンドボックスなしで実行する `--dry-run` とは別物です。

### ドライランモードの使い方は？

ドライランモードは OS サンドボックスを無効にしてサーバーを実行し、ツール呼び出しのポリシー違反を記録しながら転送する。マニフェスト検査には設定した `--fail-on` の閾値が引き続き適用される。サンドボックスなしで実行されるため、ファイル変更や通信などの副作用が起こり得る。ドライランは副作用のない検証モードではない（起動を伴わない前提確認には [`plan`](#47-plan--起動前診断) を使う）:

```bash
mcp-writ run --dry-run --policy policy.kdl --audit-log ./audit.jsonl -- node my-mcp-server.js
```

Linux では、ポリシーに `binary-hash`・`entrypoint-hash`・`lockfile-hash` の
いずれかがあると（生成された草案には付きます）、ホスト上の dry-run はサーバーを
専用の PID 名前空間で動かし、セッション終了後にプロセスが残らないようにします。
`mcp-writ` 自体が強制終了された場合も同じです。
ファイル・ネットワーク・ユーザー ID はホストのままですが、その中では `sudo` などの
権限昇格は使えません。非特権のユーザー名前空間を許可していないホストでは、起動を
`pinned workload: …` で拒否します。その場合は `plan` と、サンドボックスありの
`run` で確認してください。

ドライランモードでは:
- `tools/call` のポリシー違反は `[DRY-RUN]` プレフィックス付きでログされ、サーバーへ転送される。ただし `tools/list` の収集や `list_changed` 再検証の進行中は、`tools/call` が一時的に拒否される（fail-secure）
- 既定の `--fail-on high` では、初見 `tools/list` の Critical / High は **fail-closed**: クライアントは JSON-RPC エラーを受け取り、`result` は無い（enforce と同じ）。`list_changed` 再検証の失敗（検証失敗や内部 re-list へのエラー応答）も同様にセッションを abort する。クライアント起点の `tools/list` の検証失敗（baseline・ハッシュ不一致など）も同じく fail-closed: クライアントは JSON-RPC エラーを受け取り、応答は転送されず、セッションを abort する
- Warden サンドボックスは**完全にスキップ**されるため、サーバーの動作（ファイル書き込み、通信など）は実際に効果を持つ
- `tools/list` はドライランではフィルタされない — 広告された全件が転送され、通常運用で隠されるはずのツールは `action: "observed"` の `tools_list.filtered` 監査イベントとして記録される
- 転送した `tools/call` 違反の監査ログは `action: "denied"` の代わりに `action: "observed"` 判定を使う

### 実際の MCP サーバーがポリシー下で動くか確認するには？

`check-server` スクリプトを使います — Cargo ビルドなしで `mcp-writ` 経由でサーバーを実行します。

```bash
scripts/check-server.sh --policy policy.kdl \
  --call '{"name":"read_file","arguments":{"path":"/srv/data/marker.txt"}}' \
  -- node /opt/mcp-server/server.js /srv/data
```

```powershell
# PowerShell では `--` セパレータは不要です。名前付きパラメータ以降がサーバーコマンドになります。
# Windows 起動では win-realpath-stub.cjs をプリロードし、シンボリックリンク解決を無効にします
# — 実サーバー e2e や検証ワークフローと同じ起動形です。
.\scripts\check-server.ps1 -Policy policy.kdl `
  -Call '{"name":"read_file","arguments":{"path":"C:/srv/data/marker.txt"}}' `
  node.exe --preserve-symlinks-main --preserve-symlinks `
  --require (Resolve-Path tests\fixtures\real_servers\node\win-realpath-stub.cjs).Path `
  server.js C:\srv\data
```

各スクリプトはまず dry-run で `server/discover` を送ってプロトコル世代を検出し、交渉した世代のハンドシェイクと `tools/list` を実行します。`2025-11-25` では `initialize` → `notifications/initialized` → `tools/list`、`2026-07-28` では `initialize` を送らず `server/discover` と各要求の `_meta` による `tools/list` を使います。サンドボックス下で同じやり取りを繰り返し、任意で `tools/call` を 1 回サンドボックス下で実行します。応答に `result` がない、`error` を含む、または呼び出し結果が `isError` の場合に非ゼロで終了し、監査ログの末尾 20 行を表示します。`tools-list-hash` を固定した一般的なサーバーのレビュー済みポリシーは `examples/policies/` にあります。[ポリシー作成ガイド](policy-authoring.ja.md)と[実 MCP サーバー検証](development.md#real-mcp-server-verification)を参照してください。

### ポリシーファイルが提供されない場合はどうなりますか？

MCP Writ は以下の**デフォルトポリシー**を使用する:
- `policy version=1` で `stdio` トランスポートを設定
- ツールエントリなし（デフォルト拒否により全ツールが拒否される）
- ファイルシステムとシステムコールの許可リストは空
- すべてのアウトバウンドネットワークトラフィックをブロック（`deny_all_others` のデフォルトは true）

これは意図的に制限的である。本番利用では必ずポリシーファイルを提供すること。

### MCP サーバーが必要とするシステムコールを確認するには？

`inspect` サブコマンドを使用してサーバーバイナリを解析する:

```bash
mcp-writ inspect --format json /path/to/my-mcp-server
```

出力にはシステムコール番号を名前に解決した `syscalls` セクションが含まれる。これを `defaults.syscalls { allow ... }` の出発点として使用する。

解釈系とスクリプトでは、`inspect` は解釈系バイナリを能力の正と**しない**。`inspect server.py`（または `generate-policy -- python server.py`）を使い、ソース / AST 経路を通す。

### 障害が Auditor・サンドボックス・spawn・サーバー自身のどこで起きたか切り分けるには？

診断は確立した事実のみを stderr と JSONL 監査ログに報告する。stdout には常に JSON-RPC フレームのみが流れる。次の表を使う:

| 兆候 | 出る場所 | 意味 |
|---|---|---|
| `tools/call` への JSON-RPC `error` 応答。監査イベントは `tool_call.denied` | stdout フレーム + 監査ログ（`request_id` は生 JSON トークンをそのまま保持する。文字列 id は引用符付き。型付き id に戻すには値を JSON としてパースする） | **Auditor のポリシー拒否** — リクエストがサーバーへ届く前にポリシー違反だった |
| メッセージが `frame-too-large` で終わる JSON-RPC `error`（`code: -32001`）。id は要求のものか `null`。監査イベントは `reason=frame-too-large` の `mcp_message.denied` | stdout フレーム + 監査ログ（`details` に `frame_bytes`/`frame_limit` を持つ） | **Auditor のフレーム上限拒否** — 片側の JSON-RPC フレームが `--max-frame-bytes`（既定 10 MiB）を超えた。その要求だけが失敗し、セッションは次フレームで継続する。ただし、フレームが終わらない場合、未応答の要求がある間に最上位の `id` を読み取れない応答が届いた場合、Auditor 自身の内部 `tools/list` への応答だった場合（`id` を読み取れても）は終了する（[フレーム上限](#frame-cap)）。`id` を読み取れて、それが未応答の要求のどれとも一致しないだけなら終了しない。正当に大きなフレームを出すピアなら上限を上げる |
| `request denied (init-order): "<method>" arrived before the session was initialized — send initialize, wait for its result, send notifications/initialized, then other requests` と読める JSON-RPC `error`（順序違反した*サーバー*には方向に応じた文言 `— a server request other than ping must wait for the client's notifications/initialized` が返る）。同じ診断が stderr に1度だけ出る（初回の拒否のみ）。監査イベントは `reason=init-order` の `mcp_message.denied` | stdout フレーム + stderr 1行 + 監査ログ | **MCP 初期化順序の違反** — ハンドシェイク完了前にリクエストが届いた。クライアント→サーバーでは `initialize` の結果が戻るまで `initialize` と `ping` のみが送れる（結果到達後は他の要求も通る）。サーバー→クライアントでは `ping` 以外の要求は `notifications/initialized` を待つ。ピアの送信順序バグであり、ポリシー拒否ではない |
| `initialize` の id に `response rejected (unsupported-version): server negotiated unsupported protocol version "<v>" (supported: <list>)` と読める JSON-RPC `error`。同じ1行が stderr にも1回出る。監査イベントは `reason=unsupported-version` の `mcp_message.denied` | stdout フレーム + stderr 1行 + 監査ログ（`details` に `server_protocol_version=<v>`/`supported=<list>` を持つ） | **未対応の交渉プロトコル版** — サーバーが `initialize` に mcp-writ が受理できない `protocolVersion` で応答した（`initialize` で交渉できるのは `2025-11-25` のみ。`2026-07-28` は `server/discover`/`_meta` で交渉するもので `initialize` では受理されない）。セッションは開いたまま: `ping` は生存確認として応答しうるが、初期化を要する他のメソッドは交渉が成立するまで init 順序で失敗し続ける。再送した `initialize` は再交渉できる |
| stderr に `Server verification failed: ...` でセッション中断 | stderr + セッション終了 | **サーバー側検証の失敗** — 検証不能な `tools/list`、不正なサーバーフレーム、検証途中で stdout を閉じたサーバー。リクエスト単位のポリシー違反ではない |
| `Error: failed to spawn MCP server ... Sandbox setup failed during '<stage>' stage on <os>:` | stderr + `server.error` 監査イベント | **サンドボックス設定/適用の失敗**。`<stage>` は確立した段階（`policy` 変換、`prepare` 成果物、`apply` OS 状態への適用） |
| `Error: failed to spawn MCP server ... Process spawn failed:` | stderr + `server.error` 監査イベント | **汎用 spawn 失敗** — exec 自体の失敗（不正な exe、EACCES、fork/pre-exec エラー）。失敗段階は未確定であり、サンドボックス適用失敗とは報告しない |
| `result.isError` のツール結果（例: `structuredContent.error: "EACCES"`） | stdout フレーム（通常のツール結果） | **サーバー（子プロセス）側のアクセス失敗** — Auditor は許可し、サーバー自身の `open`/`stat` が失敗した。Warden やポリシーの拒否として再分類されない |
| namespaced 起動時の `init refused: ERR <stage> errno=<n>` または `init post-GO failure: ERR <stage> errno=<n>` — 確立した組み合わせには環境ヒントが続く: `ERR proc-mount errno=1` → 再マウントには完全に見える `/proc` が必要（コンテナ・入れ子 userns でマスクされた `/proc` は `EPERM` を返す。このホストでは `--linux-mechanism native` を使う）。`ERR unshare errno=1`/`ERR idmap errno=1` → 非特権 userns・sysctl 制約。`ERR exec errno=2` → ワークロードのパスが init の覆う木（`/run`、および resolv.conf リダイレクトが覆うときの `/tmp`）の下にある可能性 — 起動前のスクリーンが通常は先に拒否するため、相対・cwd 依存の綴りがすり抜けたケース | stderr + 起動拒否 | **namespaced の環境制約** — stage 名と errno は init の生の証跡そのままで、続くヒントが確立した原因を名指す。起動前には同じ制約が `plan.mechanism` の `missing: ["proc_mount"]` として現れる |
| 起動拒否が `plan.mechanism` の `missing` に `workload_masked:/run` または `workload_masked:/tmp` を載せる、または stderr が `... resolves under a masked tree` を名指す | stderr + `plan.mechanism`/`--report` + `server.connected` details（auto→native 時） | **覆われる木のワークロード判定** — 解決済み実行ファイル・第 1 ペイロード引数・pin 済み entrypoint が namespaced init の私的 tmpfs で覆う木の下にあり、名前空間内では決して解決できない（従来の症状は `ERR exec errno=2`）。`auto` は native が要求を満たせばそれを選び、`namespaced` 明示指定は拒否する。ワークロードを覆われる木の外へ移すか `--linux-mechanism native` を使う |
| `plan.mechanism` の `violations` または起動拒否が `fs allow '<path>' is rooted under a masked tree` を名指す | stderr + `plan.mechanism`/`--report` の violations（auto→native 時） | **置き換えられる木の grant 判定** — 宣言された fs grant が `/run` `/tmp`（私的 tmpfs で覆われる）や `/proc`（新しい procfs で置き換えられる）の下にあり、承認済みオブジェクトは名前空間内に存在し得ないため、その grant は dead policy となる。`auto` は native が要求を満たせばそれを選び、`namespaced` 明示指定は拒否する。生成されたランタイム baseline は `/proc` 読み取り grant を持つことがある — namespaced 起動では取り除くか、`auto` に native を選ばせること |
| 子プロセスがシグナルで終了し、`mcp-writ` が `128 + sig` で終了（Unix） | 終了コード + stderr の `MCP server exited with code N` | **子プロセスのシグナル死** — 例: SIGKILL は 137。seccomp キルは SIGSYS（159）として通常の exit 1 と区別される |

経験則は 2 つ。子プロセス側の `EPERM`/`EACCES` 文字列は、ツール結果であれ子の stderr であれ、**サーバー自身の** アクセスに関する証拠であり、Warden が拒否した証拠ではない。そしてポリシー拒否は必ずツール名とクライアントのリクエスト id を持つ `tool_call.denied` イベントを残す。それが無ければ、その拒否は Auditor によるものではない。

---

## 8. 構造的限界と残存リスク

本節は、実装が残す境界を固定した仕様である — 各制御が**止められること**、**検知しかできないこと**、**残るもの**を分けて記す。自身の脅威モデルに照合して読むこと。ここにある項目は未発見の欠陥ではなく仕様である。機構ごとの制限リストは各コマンドの節と `--report.limitations` 出力にあり、実施済みの証跡は `docs/validation/` にある。本節は機構をまたいで残る構造的な限界を集約する。実装の変更で残存が解消された場合、該当項目は「解消済み」に更新する — 開示を弱める方向には更新しない。

### 8.1 検査の境界 — RPC 検査とサーバー内部動作の乖離（TOCTOU）

Auditor は `tools/call` リクエストがプロキシを通過する時点で判定する。サーバープロセスがその引数をその後どう使うか — 実際にどのファイルを開き、どのホストへ接続し、どのコードを実行するか — は検査の後の、サーバー内部の動作である。検査された値は intent の表明であり、サーバーの後の振る舞いの証明ではない。検査時点と使用時点の間で状態は変わり得る。この隙間（TOCTOU）は RPC 層検査の構造的な境界であり、実装の見落としではない。

使用時点の強制が存在する箇所では、この隙間は閉じる:

- **OS 規則の対象となるファイルシステムパスは `open` 時点で再判定される。** Linux では `defaults.filesystem` と許可済みツールすべての `filesystem` が 1 つの Landlock ruleset に合成され、サーバーが実際にオブジェクトを開く時点でカーネルが強制する — RPC 検査を通過したパス引数が使用時点までに別オブジェクトを指すようになっても、ruleset と突き合わされる。グローバルリストは macOS の SBPL と Windows の AppContainer/DACL でも同様に使用時点で強制される。残るのは隙間ではなく粒度である: カーネルの下限は許可ツールの grant の和集合であってツール別規則ではなく、macOS/Windows ではツール別 `filesystem` 規則に OS の下限自体がない（Auditor のみの検査 — [OS 別の適用範囲](#os-別の適用範囲)を参照）。
- **起動対象のハッシュ pin は `exec` まで保持される。** 検証 → 束縛 → 直前再検のチェーンは、実行ファイルイメージについてパス名ではなく **pin 済みオブジェクト**を exec する spawn で終わる — Linux では継承される `/proc/self/fd` ディスクリプタ、その他の Unix では所有者限定ディレクトリの staged コピー、Windows ではセッション中 share-mode ピンを保持した実パス — 最終検査の後のパス名差し替えやインプレース書き換えは未検証バイトを忍ばせられない。ペイロードに束縛されたエントリポイントスクリプトは**実パスで起動**される — インタプリタがそのパスを基点にモジュール解決を行うため — 直前再検査が最後のゲートとなる（Windows では share-mode pin がセッション中保持される。Linux namespaced 経路でも init が検証済みコピーをそのパスへ mount するが、これは多層防御にすぎず、ホスト側 rename は bind mount が従う dentry ごと動かせるため、root 制御パス証明の代替ではない）。残存は、後から名前でロードされるコード — import、Node の `--require`/`--import` ペイロード、`#!` 行が選ぶインタプリタ、プラグイン、ダウンロード — であり、起動ごとに `code_identity.mutable` に記録される。
- **`unotify-run` は読み取った sockaddr を判定し、その connect をエミュレートする。** supervisor は通知時点で子プロセスのメモリから `connect(2)` の引数を読む — 同じ検査→使用の形だが — 拒否判定はその syscall をそのまま失敗させ、許可は検査した sockaddr で*エミュレート*され子の syscall は再開されないため、検査後に子がバッファを書き換えてもカーネルへは届かない。

検査時点に留まるもの: ファイルシステム以外の引数（ホスト・URL・コマンド・クエリ値は書かれた形で検査される — サーバーがそこから導出するものは OS サンドボックスでは再判定されない）、どの OS 規則にも覆われないファイルシステムオブジェクト、そしてサーバーが許可された権限の内側で行う全ての動作。許可されたファイルを読み許可された接続へ流すサーバーは、検査可能な規則に違反しない — opt-in の `deputy` と `trajectory` 検査は、この混乱した代理人類型の特定の形を RPC 層で狭めるものであり、一般問題の解ではない。

### 8.2 ランチャー型起動のピン留め（`npx`、`python -m` など）

`npx <pkg>`、`npm exec`、`uvx` / `uv run`、`python -m <module>`、`docker run …` のようなランチャーは、ペイロードを実行時に選ぶ — argv が指すのはパッケージやモジュールのトークンであり、束縛可能なファイルではない。この起動形は `code_identity.kind: "launcher_or_module"` と記録される: pin が束縛できるのは解決済み `argv[0]` イメージ（ランチャー自体）までであり、それも `binary-hash` が宣言されている場合に限る — ハッシュ項目が一切無ければ integrity-pin されるものは何もない。選択されるペイロードは `mutable` に列挙される。`generate-policy` は `binary-hash` のみを出し、束縛できないペイロードを `// REVIEW:` コメントで名指しする — 架空のハッシュは出さない。解決済みパッケージファイルを指す `entrypoint-hash` でこの形を救うことは**できない**: entrypoint のターゲットは起動実行ファイルかその第 1 ペイロード引数でなければならず、パッケージ名はそのどちらでもないため束縛段階で起動が失敗する。

ペイロードを pin するには、解決済みのエントリポイントを直接起動し、**両方** — インタプリタとスクリプト — を pin する:

```bash
# npx -y @acme/mcp-server --flag の代わりに:
mcp-writ run --policy policy.kdl -- \
    node /opt/mcp/node_modules/@acme/mcp-server/dist/index.js --flag
```

```kdl
server "acme" {
    binary-hash "sha256:…" target="/usr/bin/node"
    entrypoint-hash "sha256:…" target="/opt/mcp/node_modules/@acme/mcp-server/dist/index.js"
    lockfile-hash "sha256:…" target="/opt/mcp/package-lock.json"
}
```

この組み合わせは助言ではなく強制される: ペイロード引数に束縛される `entrypoint-hash` は、解決済みインタプリタを束縛する `binary-hash` が無ければ起動を失敗させ、解決済み実行ファイルにモデル化済みオプション文法が無い場合（リネーム・未認識のインタプリタではペイロード境界を証明できない）も同様に失敗する — pin 済みスクリプトが pin なしインタプリタで走ることはない。`lockfile-hash` は依存マニフェスト自身の内容を検証するがプロセスは束縛しない — レビュー済み依存集合の記録として保持する。ダイジェストはデプロイ先ホストで再計算し、パッケージやインタプリタの更新時に再生成する — [`check`](#415-check--ポリシードリフト再検証) が同じ pin を CI で再検証する。

Unix では、pin 済みスクリプトは実パスで起動するため、許可されたどのワークロードもそのパスを置換できないという証明が起動の条件になる。ユーザー所有だけでは不十分である — 許可されたワークロードは通常ランチャーと同じ uid で動き、ユーザー所有ファイルはすべてその制御域に入る。スクリプトは通常ファイルで、葉と表記・正規化両方の置換チェーンの全構成要素が root 制御下になければならず、ワークロード自体も uid 0 であってはならない — root のワークロードは root 所有ファイルでも置換できるためである。Linux と macOS では FUSE 系ファイルシステム上の葉やチェーン構成要素はこの証明を満たさない — ユーザースペースサーバーが所有権・同一性・バイト列を作れるためである。これを証明できない起動は fail-closed で拒否される。Unix 経路で pin するスクリプトは root 制御のストアに置くこと。意図的に共有するツリー向けに `MCP_WRIT_ALLOW_REPLACEABLE_PATHS=1` が監査される明示的な opt-out としてある。この要件は Linux namespaced 経路を含む全 Unix 経路で同じである。init は検証済みバイトを名前空間の内側でそのパスへ bind-mount するが、これは多層防御にすぎない — ホスト側の rename は bind mount が従う dentry ごと動かせるため、mount は immutability の証明ではない。Windows ではセッション中保持される share-mode ピンがより強い役割を果たし、pin 済みファイルはサーバー実行中に変更・リネーム・置換できない。

**実務上の意味: 現実のスクリプトエントリポイントの大半は、ネイティブ Unix 起動では pin できない。** `npm`/`pip`/`uv` でユーザー所有ツリー（`~/project/node_modules`、`~/.npm`、`~/.local`）へインストールされたサーバーは、定義上そのユーザーで動くあらゆるもの — 以前にサンドボックス化されたワークロードを含む — が置換できるため、その `entrypoint-hash` は起動時に fail-closed で拒否される。正直な選択肢は、優先度順に:

1. **ワークロードをコンテナ/VM で動かす**（`run-image`、`containerize`）— 不変性の境界がホストのファイル所有権ではなくゲストの mount namespace になり、ホスト側プロジェクトツリーの所有者に関係なく pin が機能する。
2. **エントリポイントを root 制御のストアへインストールする**（例: `/opt/mcp/…` を root 所有・group/world 書込み不可の祖先で）— デプロイに実際のオペレーター制御インストール手順がある場合。
3. **`MCP_WRIT_ALLOW_REPLACEABLE_PATHS=1` を有効にする** — 監査されるダウングレード — 同一 uid のプロセスが検証と exec の間にスクリプトを入れ替えられることを受け入れる。ダウングレード下の pin も正直なドリフト（パッケージの再ビルド、ファイルの編集）は検出し監査ログに記録されるが、すでに同一 uid で動く悪意あるプロセスに対する境界では**ない** — それとして扱うことは、root 制御要件が閉じるために存在する露出を黙って再発生させる。インタプリタ単体の pin（root 所有の `node`/`python` への `binary-hash`）はどちらにせよ影響を受けない — 実行ファイル自体はパスで再オープンされるのではなくスナップショット exec されるため。

どちらの形でも pin されずに残るもの: インタプリタが実行時にロードするモジュール（import、`--require`/`--import` ペイロード、プラグイン、ダウンロード）、およびスクリプトを直接起動したとき `#!` 行が選ぶインタプリタ — 後者は `generate-policy` が `// REVIEW:` で指摘し、これらの残存はすべて起動レポートの `code_identity.mutable` で列挙できる。

起動コストの実測値（WSL2・カーネル 6.18・x86-64）: `node` v22.20.0（117.5 MiB イメージ）への `binary-hash` と 5.4 KiB スクリプトへの `entrypoint-hash` を両方 pin した起動では、実行ファイルの全読みは**2 回** — 初回検証の 1 回と、seal 済みスナップショットの書き込みとハッシュ計算を同じ走査で行う 1 回 — で、entrypoint は**1 回**（束縛時と spawn 直前の再検査は保持ハンドルと記録済みスタンプに対して行い、オブジェクトが変化したと証明できる場合、あるいはスタンプがファイルシステムのタイムスタンプ粒度の内側にあり同一ティック内の書換を排除できない場合、あるいはファイルシステムの時計がカーネル管理でなく記録済み ctime を復元できる場合に再ハッシュする）。従来実装では実行ファイルを 6 回、entrypoint を 4 回読んでいた。`strace -ff` による計測では、実行ファイルに対する guard 側の `read` バイト量は約 470 MiB から約 235 MiB に、1 起動あたりの traced `read` 総量は約 589 MiB から約 237 MiB に減り、実サーバー `@modelcontextprotocol/server-filesystem`（stdio、`MCP_WRIT_SKIP_SANDBOX=1`、7 回の中央値）の spawn→`initialize` は、ソフトウェア SHA-256 バックエンドに固定したビルド（`sha2_backend="soft"` — SHA 拡張命令を持たない CPU と同一の圧縮経路。本ホスト自体は `sha_ni` あり）で 1.15 秒から 0.56 秒に改善した。同ホストの `sha_ni` 有効ビルドでは `node` v22.11.0（112 MiB・5 回）で 0.57 秒から 0.33 秒を記録している。小さいインタプリタへの binary-only pin（`python3.12`、7.6 MiB）でも読取回数は同じく削減される — 実行ファイルへの guard 側 `read` は約 31 MiB から約 15 MiB — 一方、インタプリタ自身の起動が支配的なため壁時計の差は小さい（0.39 秒 → 0.35 秒）。なおこのカーネルは `/proc/<pid>/io`（`rchar`）を公開しないため、読取量はシステムコールのバイト総量で計測した — `rchar` を持つホストでは同じ値がそこからも取れる。

引数分類コストの実測値（同一ホスト・同一ビルド設定）: `tools/call` 検査経路は `f00e28a` 時点のようには単一引数のサイズに比例しなくなった。`run` 経由の `{"note": "<payload>"}` 単発呼出し（同じ scripted stdio フィクスチャ、`MCP_WRIT_SKIP_SANDBOX=1`、9 回の中央値）と同サーバー直結との往復遅延:

| 引数サイズ | direct | proxy（修正前） | proxy（現行） |
| ---: | ---: | ---: | ---: |
| 64 B | 0.11 ms | 0.29 ms | 0.25 ms |
| 64 KiB | 0.17 ms | 1.13 ms | 0.96 ms |
| 1 MiB | 2.03 ms | 113.5 ms | 13.1 ms |

直結に対する proxy 側の増分は 1 MiB で約 111 ms から約 11 ms — 半減目標を上回る削減。`check_request` 内の分類ウォークは 1 MiB 呼出しあたり約 97 ms から約 6–8 ms、`perf stat` の命令数は約 344 G から約 18 G に低下した。`perf` 内訳では修正前コストの大半が NFKC 正規化（約 46 %）と UTF-8 lossy デコード（約 9 %）で、変更後は正規化関連サンプルが 1 % 未満。削減は検査の省略ではなく再利用と早期終了による: ASCII 値は NFKC で恒等のためコピーを作らず借用する、呼出側が `normalize_fs_argument` の一回の結果を `is_secret_path_normalized` / `looks_like_network_target_normalized` に渡して被呼出側に再正規化させない、コンパクト URI コピーは `:` スキーム標識がある場合のみ構築する、そしてセレクタ区切り（`/` `\` `:` `~` `$` `%` `@` `.`）を持たない印字 ASCII トークンは正規化が恒等で全 shape 判定が偽と証明できるためキー語彙とオーバーレイ判定へ直行する。秘密パスオーバーレイ自体は省略しない — `resolve_for_authorization`（1 呼出しあたり約 9 回の有界な path-lookup syscall、引数サイズ非依存）が bare トークンを cwd やシンボリックリンク祖先経由で予約綴りに解決し得るため — ただし字句ゲートで一般的なミスは安く済む。全入力で分類結果は不変であり、変更は計算経路のみである。

### 8.3 egress 宛先制御の残存リスク

以下のリスクは egress 強制経路 — [`dns-gate`](#49-dns-gate--ポリシー評価-dns-リゾルバ) と IP 層 consumer（[`unotify-run`](#410-unotify-run--seccomp-user-notification-ip-層-poc)、namespaced 経路（`run --linux-mechanism namespaced` または [`namespaced-run`](#411-namespaced-run--名前空間--tun-tcpudp-プロキシ-poc) PoC）、[`ebpf-run`](#412-ebpf-run--cgroup-ebpf-socket-addr-フック特権-opt-in)、[`macos-proxy-run`](#413-macos-proxy-run--loopback-connect-プロキシ宛先制御)）、および Windows `psec` — が実際に動く場所の話である。native の `run`（明示指定、または namespaced 利用不可・充足不能で `auto` が選択した場合）では名前層・IP 層は Auditor のみの検査のままである（どのセルが OS 強制かは[OS 別の適用範囲](#os-別の適用範囲)を参照）。以下は*強制経路*がなお残す開口部であり、既定経路が既に守るという約束ではない。各リスクで「**止められること**」「**検知に留まること**」「**残るもの**」を分けて記す。

**DoH / 暗号化 DNS。** DoH/DoT（リゾルバサービスへの 443/853）を話すワークロードは*名前*層を丸ごと迂回する — ゲートは経由して解決されるクエリしか判定しない。*止められること:* IP 層が強制される場所では、ポリシーが許可しないリゾルバ宛先は他の宛先と同じ拒否フローである — `deny cidr=` / 既定拒否は 853/443 にも同じく効く。namespaced 経路の内側では、ワークロードが選んだリゾルバアドレスに関わらず port-53 のやり取りは全て組み込みゲートがインターセプトする。*検知に留まること:* 拒否されたフローは `sandbox.network_denied`（`layer=ip`）を残す。許可済み TLS の内側の DNS を区別する記録は存在しない。*残るもの:* 許可済み CIDR/FQDN が暗号化 DNS を兼ねる場合、それは名前層の観測できない TLS の内側を通る — 内容を検査しない設計なので、許可済み宛先への DoH は原理的に届かない。

**ECH（暗号化 ClientHello）。** どのコンポーネントも TLS SNI から判定を導出しない — 名前層は DNS であり、CONNECT プロキシは明示された CONNECT 宛先を読む — したがって ECH が奪う強制基盤は存在しない。*残るもの:* 運用上の一点のみ — 許可済み TLS フローの内側の ClientHello は不透明であり、監査ログの上に SNI を検知源とする検出ルールを組んでもここでは何も観測しない。

**ハードコードされたリゾルバ。** システムリゾルバ契約を外れるワークロードは仕様上 fail-closed である: *止められること* — ゲートへ届かない名前解決は利用可能な grant を生まず、リゾルバへの接続自体が IP 層で素の宛先として判定される（`deny cidr=` / 既定拒否で拒否）。namespaced 経路の内側では、選ばれた宛先アドレスが何であれ port-53 の TCP/UDP は組み込みゲートだけが応答する — ハードコードされたリゾルバアドレスは尊重されずインターセプトされる。*検知に留まること:* 拒否されたリゾルバ接続は `sandbox.network_denied`（`layer=ip`）を記録し、インターセプトされたクエリはゲートの通常の許可/拒否レコードを出す。*残るもの:* port 53 の DNS を通らない名前解決（fs ポリシーが許可する hosts ファイル、許可済みフローの内側にある非 53 番ポートのリゾルバ）は名前層の外である。

**TTL レース。** ポリシーが判定した応答の直後に、名前が別アドレスを引き直し得る。*緩和:* 発行される grant はすべてチェーン最小 TTL にスコープされる — 別名経由で辿り着いたアドレスは、それを供給したレコードよりも、次の再解決よりも長生きしない — 失効は `connect` 判定ごと（unotify）、データグラムごと・受理フローごと（namespaced プロキシ）、カーネル内の `ktime_get_boot_ns` 比較（ebpf）で強制される。CONNECT プロキシ自身の解決は `getaddrinfo` が応答 TTL を公開しないため固定の 5 分キャップとなる。*検知できること:* `sandbox.network_resolved` は `ttl_min` と発行 grant を記録し、監査軌跡が各 name→address 認可の生存期間を境界づける。失効後のトラフィックは `sandbox.network_denied` を残す。*残るもの:* 受理済み TCP フローは close まで判定を保持する（記録済み制限 — フロー途中では再判定しない）、応答を保持するクライアントは TTL 窓の内側では名が直後に裏返っても接続できる、および eBPF の失効クロックには [`ebpf-run`](#412-ebpf-run--cgroup-ebpf-socket-addr-フック特権-opt-in) に列挙した秒粒度・time namespace のずれがある。

**CNAME / DNAME 委譲。** 許可名の解決は、運用者が書き留めていないゾーンを横断し得る。*止められること:* 応答が示す別名チェーンの全ターゲットは同じ名前ポリシーで deny 優先つきに再判定される — 拒否ホップ、または `deny_all_others` 下で allow の無いホップは `chain-target` を記録に残してクエリを拒否する。完全にデコードできない応答、深さ上限を超えたチェーンは `SERVFAIL` / `chain-truncated` で fail-closed する。*検知できること:* `sandbox.network_resolved` は完全な `chain=a>b>c` を記録する — 許可名が実際に辿った委譲経路は事後に監査可能であり、`grants_refused` / `protected_refused` は許可リストが発行を拒んだアドレスを数える。*残るもの:* 評価は*名前*について対称的であり — ゲートは上流の応答内容を信用する。運用者がレビューしていないインフラ（CDN 自身のゾーンなど）へ委譲するチェーンを持つ許可名は、上流が書いたとおりに解決する。保証は「チェーン上の名前はすべて判定された」であり、「委譲が意図されたものだった」ではない。

**共有 IP / 同居テナント。** *止められること:* アドレスより細かいものはない — 名由来の grant は解決された*アドレス*を認可するため、その上の同居テナント（共有 CDN・ロードバランサ IP）すべてがその grant を通じて到達可能になる。IP 層の評価器は `allow host=<name>` がアドレスを認可することを起動ごとに一度警告し、CONNECT プロキシだけが grant を名に束縛する。そのアドレスへの明示的な `deny cidr=` / IP リテラル `deny host=` は依然として勝つ — ただし許可した名前も一緒に拒否する。*検知できること:* レコードはどの名前がどのアドレスを認可したかを示す（`network_resolved` の `addrs`/`grants`、`network_allowed` の `basis=allowlist-grant`）。フローがどのテナントと話したかを区別する記録はない。*残るもの:* 名前層の保証は解決された名の範囲である — そのアドレス上の同居者の集合は設計上の対象外であり、同居テナントを区別する内容検査は存在しない。

**ユーザ空間プロキシの信頼性。** 強制するプロキシは境界の一部であり、smoltcp/プロキシ実装のバグは境界のバグである。*緩和:* 小さくインプロセス（外部デーモン非依存）で、フローテーブル・カウンタ・パケットサイズはすべて境界付き、不正・断片パケットは計数付きで drop し、後始末は構造上 fail-closed — `PR_SET_PDEATHSIG` カスケードがサブツリーを回収し、親と共に閉じる TUN fd が全 egress を止める。実施済みの証跡は [validation/linux-namespaced-proxy.md](validation/linux-namespaced-proxy.md) に記録済み。*検知できること:* `proxy_stats` カウンタが drop と監査抑制（`udp_audit_suppressed`）を公開する。supervisor/プロキシの喪失は、制御を静かに失うのではなく egress を止める設計である。*残るもの:* パケット分類境界は `namespaced_packet` ターゲットでファジング済み（§8.5）だが、リレー全体のループは対象外であり、リレー内の CPU 枯渇へのレート制限はない。インプロセス supervisor を信用できない脅威モデルでは、文書化されたより強い経路は隔離バックエンド（`--isolation kata|apple-container|hyperv|windows-sandbox|wslc`）と Windows `psec` であり、別のユーザ空間プロキシではない。

### 8.4 ネイティブ経路の IPC 封じ込め（AF_UNIX とシグナル）

ネイティブ Linux 経路（`run --linux-mechanism native`、または `auto` が native を選択した場合）では、ローカル IPC の封じ込めは seccomp 条件と Landlock scope 権限の二本立てであり、それぞれにカーネル前提条件がある — レポートの `os.ipc.unix`/`os.ipc.signal` 制御がどの部分が実際に適用されたかを開示する。

- **AF_UNIX ソケット。** deny-all の egress 方針では、ポリシーの seccomp プログラムが `socket()` を `AF_INET`/`AF_INET6`（と後述の `allow unix=` opt-in）に固定し、`socketpair(AF_UNIX, SOCK_DGRAM)` を拒否する — パス名・抽象・データグラムの unix ソケットはすべて生成時点で閉じられる。seccomp 条件なのでカーネル ABI には依存しない。*オープン*な方針では `socket()` は無制限であり、残る仲介は抽象ソケット向けの Landlock scope 検査（ABI v6 以降）だけである。`allow unix="<パス>"` は `AccessFs::ResolveUnix`（ABI v9・カーネル 7.1）でスコープされた接続指向 unix ソケットを再許可する — この規則は、サンドボックス化された Landlock ドメインの外で作られたサーバーソケットについて、起動時に存在するソケット inode をピン留めするため、兄弟や子孫のソケット、および後で同じパスに作り直されたソケットは拒否されたままである。同一またはより深い入れ子ドメインで作られたサーバーソケットは、このパス検査なしで到達できる — Landlock はドメイン内 IPC を分離しない。古いカーネルではファミリを黙って開くのではなく選択時に拒否する。`allow unix="*"` はファミリ全体を無スコープで開き、どのカーネルでも表現できる。
- **シグナル。** `Scope::Signal` は `kill`/`tgkill`/`pidfd_send_signal` をサンドボックスドメイン内に閉じ込める — Landlock ABI v6（カーネル 6.12）以降のみ。v6 未満ではシグナル仲介は一切存在せず、`plan` と `--report` は `os.ipc.signal` を `not_applied` と示し、ワークロードは通常の uid 規則の範囲で外部プロセスへシグナルを送れる。
- **デバイス ioctl。** `AccessFs::IoctlDev`（ABI v5）は扱わない — 許可したファイルシステムツリーはそのデバイス ioctl（`/dev/tty`・ptmx）を保持する。拒否すると端末ワークロードがすべて壊れるためである。

namespaced 経路は同じ対象を別の仕組みで閉じる: 名前空間内 seccomp が `socket()` を IP ファミリへ絶対に固定し（`unix=` opt-in は選択時に拒否）、`CLONE_NEWPID` がシグナルを名前空間内 pid に限定し、`/run` をマスクする — Landlock ABI は一切不要である。

### 8.5 PoC egress 経路を採用済みに上げる基準

capability matrix にはまだ `adopted` でない opt-in の egress 経路が 3 つある: `unotify-run`（`poc`）、`ebpf-run`（`opt-in`）、`macos-proxy-run`（`opt-in`）。都合のよいホストで一度動くだけでは、採用済み既定経路に課す証拠の水準に達しない。次の 5 条件すべてを満たしたとき、経路は `adopted` に上がる:

- **実機記録のある OS／カーネル範囲。** 経路が主張するホストが [テストマトリクス](test-matrix.md) の証拠テーブルに記録されていること — 実際に動かした OS リリースとカーネルバージョンが、経路がうたう全アーキテクチャで記録済みであること。カーネル機構では、機構が主張する最古カーネルと現行カーネルの両方が必要。
- **入力境界のファジング実施。** 経路が攻撃者制御のバイト列を最初に解釈する箇所がすべて [fuzz ワークフロー](../.github/workflows/fuzz.yml) で完走するファズターゲットの下にあること。`fuzz/fuzz_targets/` は共有境界（フレーミング、JSON-RPC の解釈、namespaced パケット解析、DNS ゲートのワイヤ形式）をすでにカバーしており、`default-members` から外した兄弟パッケージの `noprop` が駆動するので通常ビルドでは決してコンパイルされない — 候補経路は自身が追加する境界のターゲットを追加する。クラッシュ入力は `fuzz-evidence` artifact として残る。`noprop` は縮小しないため、見つかった入力は手作業で最小化して単体試験 fixture にし、後続 PR で直す。
- **拒否監査の網羅。** 経路が起こし得る OS レベルの拒否はすべて、`sandbox.network_denied` 系のレコードを残すか、仕様上観測不能であると断言されるかのどちらか — 黙って欠けることはない（`denial_audit_e2e` が固定する）。
- **`plan`／`report`／JSONL の一致。** `plan`、起動 `--report`、監査ストリームが同じ起動について同じ制御を記述すること — 制御 id は capability-matrix 行と一致し、`not_applied` は主張せず開示する。
- **限界の文書化開示。** `capability-matrix.json` の `deficiencies`/`select`/`refuse` 行が残存する開口部をすべて挙げていること — レビューで再発見されるものを残さない。

現時点（v0.5.3）の充足状況:

| 経路 | matrix | 記録済み範囲 | 境界ファジング | `adopted` に欠けるもの |
|---|---|---|---|---|
| `unotify-run` | `poc` | CI / Linux tests の hosted Ubuntu 脚で `unotify_e2e` | 共有ターゲットがフレーミング/プロトコル読みをカバー。seccomp-notify の判定経路自体は未ファジング | notify 経路のファジング。hosted-Ubuntu カーネル以外のカーネル範囲記録 |
| `ebpf-run` | `opt-in` | 特権 WSL2 カーネル 6.18 の記録 1 件 — `ebpf_e2e` 9/9、手動のみ | 共有ターゲット以外なし | 主張カーネル範囲での実特権ホスト記録。CI で見える実行 |
| `macos-proxy-run` | `opt-in` | Platform tests の macOS 脚で `macos_proxy_e2e` | 共有ターゲット以外なし | 2 件目の macOS リリース記録。CONNECT プロキシ経路のファジング |
