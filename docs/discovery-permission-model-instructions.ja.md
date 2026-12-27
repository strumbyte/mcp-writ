# Windows・Linux・macOS 共通の discovery 権限モデル移行手順書

**状態　将来対応・未着手**

対象は mcp-writ のサンドボックス付き `tools/list` discovery。実装を再開するときに使う。設計の背景は [共通の discovery 権限モデル案](discovery-permission-model.ja.md) を参照する。旧手順書 `linux-discovery-path-budget-instructions.md` の直下限定・予算による途中打ち切りは採用しない。

## 完了条件

同じ起動指定、依存関係、ファイルシステムの状態、OS 機能で予算だけを変えたとき、**成功した実行同士で権限が変わらない**こと。計画を安全に適用できなければサーバーのコードを実行せず、原因を示して失敗する。既存の実サーバー、ヘルパーとその同梱データが引き続き使えることも必須とする。

- 予算を理由に個別許可を再帰許可に広げたり、PATH の一部、プラグイン、依存ファイルを落として起動したりしない。条件を変えた自動再試行も行わない。
- OS ごとの規則数や ACL の形は異なってよい。共通の利用シナリオで、何が読めるか、実行できるか、拒否されるかを比較する。既存の OS 固有の基盤権限と discovery が追加した権限を区別する。
- 必須の対応範囲は `generate-policy --live-discovery` と実サーバーからツール一覧を取得する `check`。通常の `run`、自己診断、KDL の意味、隔離の既定値は変更しない。共有コードの影響は回帰試験で確認する。

## 1. 再開時に基準を固定する

1. チェックアウトの AGENTS.md を読み、Windows では PowerShell セッションごとに `. .\.local\use-project-temp.ps1` を実行する。`git status --short`、`git rev-parse HEAD`、`git diff` で現状を確認する。バックアップと検証記録は `.local`、Cargo の出力はチェックアウト内の `target` に置く。
2. 手順書作成時の HEAD は `405ffa9`。その時点では [9p/v9fs 上の PATH 候補を除外する変更](../src/legislator/tools_list/grants/roots.rs) が未コミットの作業ツリーにあった。再開時はコミット番号だけに頼らず、`path_dir_roots_from_entries_with_probe` と Warden の最終 FD 検査、対応テストの有無を確認する。仲介不能と確定した PATH だけの候補を除外し、必須の 9p 入力は拒否する挙動を保持する。
3. 以下のソースを関数名で再確認する。既に設計が変わっていたら、その差分を記録してから未解決の項目に絞る。

| 調査対象 | 確認箇所 |
|---|---|
| 生成と照合の呼び出し | `src/commands/generate_policy.rs`、`src/commands/check.rs`、`src/legislator/tools_list.rs` の `fetch_tools_list_detailed_with` と `spawn_server_sandboxed_reporting` |
| 権限の由来 | `src/legislator/tools_list/grants.rs` の `discovery_policy`、`grants/roots.rs` の `command_discovery_root_sets` と `discovery_exec_map_dirs` |
| 走査・統合・拒否 | 同じ `grants/` 内の `scan.rs`、`plan.rs`、`collapse.rs`、`sbpl.rs`、`secrets.rs`、`spellings.rs` |
| OS への適用 | `src/warden/mod.rs` の `DiscoveryGrants`、`landlock_impl.rs`、`windows_sandbox/`、`windows_profile.rs`、`macos_sandbox.rs` |

## 2. 変更前に3 OS の基準値を記録する

`.github/workflows/mcp-servers.yml` と `tests/real_servers_e2e.rs` を正とする。OS、ツールチェーン、実行ファイル、起動引数、依存バージョン、隔離条件を固定する。WSL は追加の回帰環境とし、Windows ネイティブと Linux ネイティブの結果を別に記録する。

| 実サーバー | 作成時の期待ツール数 | 特に確認する依存関係 |
|---|---:|---|
| filesystem | 14 | Node.js、node_modules、引数で指定したディレクトリ |
| memory | 9 | Node.js、パッケージと実行時データの区別 |
| time | 2 | venv、タイムゾーン、ツール定義の安定性 |
| git | 12 | Git 本体、補助プログラム、同梱ライブラリ |
| fetch | 1 | Python パッケージと既存のネットワーク制限 |

各試験で、起動結果、ツール名・件数・既存の `tools-list-hash`、実際の呼び出し結果を保存する。件数とハッシュの期待値は再開時の改修前ソースを使う。変更に合わせた再固定は禁止する。

必要に応じてテスト用の計測を追加し、root の由来、走査件数、重複数、個別ファイル・一覧・再帰許可の数、適用コスト、所要時間を記録する。macOS は最終 SBPL バイト数とコンパイル時間、Windows は保持資源と ACL 復元結果を含める。秘密の内容や環境変数の全文をログに残さない。

## 3. 先に権限の比較テストを作る

- 走査件数、許可の適用コスト、macOS のプロファイル容量をテストから独立に注入する。実装と同じ計画処理を使い、製品に上限変更用の環境変数を足さない。
- 同じ fixture で上限を必要量より大きく、必要量ちょうど、1単位不足に設定する。成功時は許可対象と操作の集合が同じであること、不足時は部分的な計画・ツール一覧・ハッシュが採用されないことを確認する。より小さく同等に表現できる場合は、その表現の実コストを基準にする。
- 既存の `clean_tree_collapses_secret_free_subtrees_under_budget_pressure` と `byte_over_budget_clean_tree_collapses_even_when_count_fits` を現状再現に使う。新仕様を満たす代替テストが成立する前に既存テストを削除しない。
- 基盤の広い許可がない場所で、走査後に通常ファイルと予約名ファイルを追加する。どちらも個別許可から読めないことを実プロセスで検証する。ファイルの差し替え、別名、symlink、ディレクトリ一覧、書き込み、実行・コードマップも個別に調べる。
- PATH 上の helper が配下のライブラリ・データを読む例と、プラグイン欠落時に正常終了しながらツール数だけが減る例を加える。同名 helper の検索順、起動時の venv の選択、入れ子の node_modules も試す。

## 4. macOS の成立性を先に検証する

作成時は macOS の許可件数の判定値が 2,048、SBPL の最終上限が 640 KiB。実装記録では Homebrew CPython だけで約4,400ファイルある。現行の規則統合を先に削除すると、既存の起動が失敗し得る。

1. 現行の再帰許可への統合前のファイル集合を固定し、同じ操作とファイル種別の完全一致規則をまとめる試作を行う。未列挙の名前に一致するワイルドカードや親ディレクトリへの置換は使わない。
2. Homebrew の Python・Node.js、venv、dylib、リンクの中継点、祖先メタデータ、長い名前・Unicode・特殊文字を含む実機試験を行う。推定値と最終出力の両方を測り、コンパイル試験は監視時間を設けて実施する。
3. 現行の上限内で互換性と拒否範囲を維持できなければ、共通の既定経路への移行は保留する。上限引き上げ、包括的な再帰許可、実行時の自動切り替えで解決扱いにしない。残る超過量と、どの依存構成が原因かを報告する。

## 5. 共通計画を実装し、各 OS に適用する

1. 起動パスと解決先、PATH 候補、引数、ランタイム、依存関係、除外境界を由来付きで保持する。読み取りと実行マップに同じ解決結果を使う。バージョン確認と本取得の各起動で同一性を再検証する。
2. root の重複走査を減らす。同一の実体、論理パス、予約名の文脈、検査条件、必要範囲が一致すると証明できる場合だけ同じ起動内で証拠を再利用する。親が未検査の子や必須の子を、パスの前方一致だけで捨てない。
3. ファイル・一覧・実行・書き込みの範囲を予算とは独立に決定する。走査上限に達したら計画全体を破棄する。既存の `select_collapses` と `select_byte_collapses` による権限変更を、同じ範囲を表す方法か明示的な失敗に置き換える。最終の秘密除外、拒否との重複検査、適用前の再検証を維持する。
4. Linux は READ_DIR の継承と FD 検査、Windows は子トークンの実アクセス・ACL 継承・途中失敗時の復元、macOS はファイル種別・リンク・コードマップ・最終容量を確認する。Windows の親 PATH 全体に ACL を追加しない。Unix の PATH を一律に直下限定にしない。
5. エラーは走査、適用資源、プロファイル容量、期限、権限の競合を区別し、判明した上限・必要量・原因の由来を示す。単一の巨大ツリーが重複排除後も収まらない場合は明示的に失敗させる。ユーザーが探索対象を事前指定する機能は別途設計し、自動縮小を導入しない。

## 6. 検証と切り替え

再開時の CI 設定に合わせる。以下はチェックアウトのルートで行う基礎試験の例。

```text
cargo fmt --all -- --check
cargo test --locked --lib legislator::tools_list::
cargo test --locked --lib legislator::self_test_warden::
cargo test --locked --lib warden::
git diff --check
```

実サーバーの準備は Linux・macOS で `tests/fixtures/real_servers/setup.sh`、Windows で `tests/fixtures/real_servers/setup.ps1` を使う。各 OS で `MCP_WRIT_REQUIRE_SERVER_TESTS=1` を設定し、`cargo test --locked --test real_servers_e2e` と workflow の check-server 試験を行う。Windows のデバイス ACL を伴う試験は workflow に従い隔離された使い捨て環境で行う。WSL では Linux 側に fixture を置き、Windows PATH が混在する場合と、必須入力が 9p 上にある場合の両方を確認する。

**切り替え判定**　3 OS で既存ユースケース、予算の境界試験、拒否試験、後始末がすべて成立した場合に限り、新経路を既定にする。前提不足による skip は未検証として残す。不成立の場合は既定経路を変更せず、再現条件と残課題を記録する。設定や隔離条件を緩めた再実行で合格にしない。

最後に英日ガイドへ保証範囲と失敗時の診断を反映し、変更前後の比較表、実行コマンド、各 OS の結果、未確認事項、残る制約を報告する。
