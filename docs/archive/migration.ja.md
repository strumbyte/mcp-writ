# mcp-writ への移行

公開先は [strumbyte/mcp-writ](https://github.com/strumbyte/mcp-writ) です。
Git 履歴は新しく開始し、従来のリポジトリは別のものとして残します。

1. ソースを取得したディレクトリで `cargo install --locked --path . --bin mcp-writ` を実行し、新しい CLI をインストールします。
2. MCP クライアントの設定やスクリプトの起動コマンドを `mcp-guard` から `mcp-writ` に変更します。Rust から参照するクレート名は `mcp_writ` です。
3. 下表の環境変数を変更します。旧名は互換エイリアスではなく、mcp-writ は読み取りません。
4. 新しい CLI と同じバージョンの `mcp-secure-runner` を使い、wrap-image / containerize で作成したイメージを再ビルドします。ランナーのファイル名と、コンテナ内の `/etc/mcp-secure/`・`/var/log/mcp-secure/` は引き続き同じです。
5. ポリシーの環境選択、サーバー選択、監査ログ、許可・拒否の動作を確認してから、MCP クライアントの設定を切り替えます。

| 旧環境変数 | 新環境変数 |
|---|---|
| `MCP_GUARD_ENV` | `MCP_WRIT_ENV` |
| `MCP_GUARD_SERVER` | `MCP_WRIT_SERVER` |
| `MCP_GUARD_FAIL_ON` | `MCP_WRIT_FAIL_ON` |
| `MCP_GUARD_SKIP_SANDBOX` | `MCP_WRIT_SKIP_SANDBOX` |
| `MCP_GUARD_REQUIRE_CONTAINER_TESTS` | `MCP_WRIT_REQUIRE_CONTAINER_TESTS` |

KDL の構文と tools-list ハッシュ v4 の計算方法は維持します。内部の接頭辞 `mcp-guard-tools-list-v4:` はハッシュ形式の一部として残るため、プロジェクト名の変更だけを理由にツールハッシュを再設定する必要はありません。サーバー本体やツール定義を変更する場合は、従来どおり検証が必要です。

## KDL スキーマ v2 への移行

MCP 通過規則（`server` 内の `mcp` ブロック）は `policy version=2` でのみ受理されます。v1 のポリシーは追加規則なしでそのまま使えます — v1 の既定プロファイルは従来通り、ツール許可リストと既存の検査だけで閉じています。ただし既定プロファイルは fail-closed でもあり、`mcp` 規則のない v1 ポリシーでは `resources/list`、`resources/read`、`prompts/*`、`completion/complete`、`logging/setLevel` などの明示規則メソッドは no-rule で拒否されます。これらのメソッドを使うサーバーは v2 への移行と `mcp` ブロックでの `allow` 規則追加が必要です。現行バイナリは `version` が `1` または `2` のポリシーを受理します。`version` が範囲外のポリシーは検証段階で `unsupported policy version` として拒否します（v1 のみ対応の旧バイナリは v2 ポリシーを同じ理由で拒否します）。v2 の有効化は MRTR 追加要求の制御とあわせて公開されています。Confused Deputy の設定可能な役割（`tool` 内の `deputy` ブロック）も同様に v2 限定で、さらに `confused_deputy_protection #true` が必要です — どちらの条件も読み込み時に fail-closed となります。`deputy` ブロック導入前のバイナリも、v2 の閉じた構文により `tool` の未知子ノードとして拒否するため、これを使うポリシーが旧 v2 バイナリ上で黙って劣化することもありません。

v1 から v2 へ書き換える場合、no-rule で拒否されていた通信を `mcp` ブロックで明示許可します。`uri` 子ノードは完全一致のリテラルで、グロブ展開はしません。例:

```kdl
policy version=2
server "docs" {
    tool "search"
    mcp {
        // 2025 で従来通過していた読み取り系メソッドの明示許可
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
        // MRTR の追加要求（2026-07-28 の inputRequests 各要素）にも
        // 明示規則が必要。元要求の clientCapabilities との両方を調べる
        allow "elicitation/create"
    }
}
```

`2026-07-28` では URI 購読と `logging/setLevel` が削除され、購読は `subscriptions/listen` のフィルターに置き換わります。要求単位の `logLevel` は削除された `logging/setLevel` RPC の代替であり、Logging 機能全体の推奨移行先ではありません。Logging 機能全体は非推奨ですが、少なくとも12か月は仕様に残ります。推奨される移行先は、stdio では stderr、構造化ログでは OpenTelemetry です。

```kdl
server "docs" {
    mcp {
        // toolsListChanged だけなら規則なしでも既定で許可。
        // それ以外の通知種別と URI 範囲は明示規則が必要。
        allow "subscriptions/listen" {
            filter "toolsListChanged"
            filter "resourceSubscriptions"
            uri "file:///srv/docs/guide.txt"
        }
    }
}
```

実験的 `tasks` や拡張 `resultType` など、メソッド台帳に未登録の要求・拡張は台帳に項目が追加されるまで拒否されます。ルールで黙って通す経路はありません。拒否された要求はクライアントへ `-32001` の JSON-RPC エラー（`request '<method>' denied by MCP policy`）として返り、監査ログには `details` に理由コード（`no-rule`、`shape` など）を持つ `mcp_message.denied` イベントとして記録されます。出力される全イベント型は[ユーザーガイドの監査スキーマ](../guide.ja.md#監査ログスキーマ)を参照してください。また `2026-07-28` のログ通知は元要求の `progressToken`・`logLevel` と相関させて判定します — stdio では HTTP の応答ストリームを相関根拠に使わず、元要求を特定できない通知はそれだけを破棄して監査に記録します。独自の必須フィールドを正式仕様の要件として追加しない点にも注意してください。

## 監査 `details` キーの改名: `version=` → `revision=`

`mcp_message.*` の判定行は `details` の先頭に `dir=<c2s|s2c> kind=<request|response|notification> revision=<ワイヤ版>` を持ちます。旧表記は `version=` で、`revision=` への改名は「そのフレームの判定に使ったワイヤ版であり、ピアが名乗った `protocolVersion` ではない」ことを明示するものです。`details` 内の値表記の破壊的変更となるため、`mcp_message.*` レコードから `version=` を抽出している利用側は `revision=` へ切り替える必要があります。サーバーが実際に交渉した版は別の `server_protocol_version=` 拡張に載り、`initialize` 結果ごとに許可・拒否の別なく記録され、`unsupported-version` の拒否では `supported=<list>` と対になります。

## 監査 `outcome` 値の変更: `tools_list.filtered` が `success` に

`tools_list.filtered` は `outcome: "success"` を記録するようになりました — 広告一覧を許可セットまでフィルタするという要求された操作が完了したためです（レコードは応答の転送前にコミットされ、クライアントへの到達を意味しません）。従来は `tool_call.denied` と同じ規約で `"failure"` でした。変更はこの 1 イベント種別の値のみです: `outcome=failure` で `tools_list.filtered` を数えていた利用側は `action=denied`（`--dry-run` では `action=observed`）へ切り替えてください。outcome の値域と各イベントへの割当は[ユーザーガイドの監査スキーマ](../guide.ja.md#監査ログスキーマ)の表を参照してください — `outcome=failure` を異常の指標にしないこともそこに明記しています。

また、検証が一覧を拒否した場合にも `tools_list.verified` レコードがコミットされるようになりました — `details` に `blocked=true` を持つ `outcome: "failure"` / `action: "observed"` で、拒否応答の送出の前に記録されます。従来は不一致の記録（`tools_list.changed`、`hash.mismatch`）のみが失敗を表していました。通過した `tools_list.verified` レコードは変更ありません（`action: "allowed"` / `outcome: "success"`）。

## 監査 `details` 値の表記変更: `policy.loaded` の `source=` がパーセントエンコードに（スキーマ `"2.0"`）

`policy.loaded` はオペレータ指定のポリシーパスを `details` 内の `source=<値>` として記録します。スキーマ `"1.0"` の行はリテラル表記 — `source=/etc/mcp-secure/policy.kdl` — であり、空白や `k=v` 文字列を含むパスが `details` の追加トークンとして読めてしまいました。スキーマ `"2.0"` の行は値をパーセントエンコードします — `source=%2Fetc%2Fmcp-secure%2Fpolicy.kdl` — ので、パスの綴りが `k=v` メンバを偽造することはありません。`default` のような unreserved 文字だけの綴りはそのまま通過します。またこのトークンは `session_id` の後ろに移りました — エンコード済みパスは `details` の膨張する末尾であり、フィールドのバイト上限で切り詰められてもセッション識別子が欠けないようにするためです。

`source=` トークンの存在だけを見る利用側は影響を受けません。パスそのものを比較・表示する利用側 — リテラルのディレクトリやファイル名に一致させるダッシュボードや SIEM ルール — は、先に値をパーセントデコードする必要があります。`%` を含む `source=` 値はデコードし、`%` を含まない値はエンコード前と同じです。トップレベルの `policy_id` / `policy_version` / `policy_hash` メンバは変更ありません — 表記が変わったのは `details` 内の `source=` トークンだけです。

## 起動レポート: スキーマ `"2"` で `workers` を追加

起動レポート（`run --report`、`run-image --report`）の `schema_version` は `"2"` になった。`workers` が加わった。バージョン 1〜3 のポリシーでは空になる。バージョン 4 では、サーバーのツールを動かすプロセスごとに1件を持ち、`workers "split"` を書くと複数になり得る。`plan` と `observations` は制御ワーカーだけを表すため、これらで起動を判定する読み手は `workers[].enforcement` も読む必要がある。`run-image` のホストのレポートでは、`workers` は空で、`plan` と `observations` はホストのものなので、代わりに `guest.report` を読む。他のフィールドは変わらない。計画レポートは `"1"`、監査イベントは `"2.0"` のままである。

`run-image` は、スキーマ `"1"` のレポートも受け付ける。ホストで見つけたランナー（`runners/` か `--runner-binary`）が古い場合のためである。イメージ内のランナーは使わず、その場所にホストのランナーを重ねてマウントする。ホストにランナーがなければ起動しない。`--report` を付けるときは、ランナーに `guest-report-1` と `guest-report-auth-1` の両方の機能が必要で、どちらかがなければ起動を断る。

元の MIT ライセンスと著作権表示を保持しています。
