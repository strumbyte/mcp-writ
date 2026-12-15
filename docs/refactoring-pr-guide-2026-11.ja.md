# mcp-writ リファクタリング PR別実装手順書

策定日: 2026-11-16。照合基準: `23d8e82764d3428e5f4bf719b3eba822c582cba1`、v0.5.2。

本書は[リファクタリング計画](refactoring-plan-2026-11.ja.md)を実装するエージェント向けの手順書である。計画書は目的・優先順位・依存関係・採否の判断を、本書は変更箇所・作業順・回帰検証・性能測定・完了記録を扱う。RF番号は両書で共通とし、既存のPR番号とは区別する。

構成は[過去の実装手順書](archive/improvement-pr-guide-2026-11.ja.md)に合わせた。ただし、過去資料の完了チェック、PR番号、性能値、OS検証結果を今回の作業の実施証跡として転記しない。本書のチェックリストは策定時点ではすべて未着手である。予定する型名・target名・分割先は案であり、既存APIや実行済みコマンドを意味しない。

## 0 実装担当エージェントの開始手順

### 0.1 読む資料と現在地の確認

1. 適用される`AGENTS.md`とユーザーの指示を確認する。[計画書](refactoring-plan-2026-11.ja.md)、[modules](modules.md)、[development](development.md)、[test matrix](test-matrix.md)を読み、担当RFの依存と保証を確認する。
2. リポジトリルートで次を実行し、HEAD、作業中の変更、toolchainを記録する。行番号は移動するため、本書のファイルとシンボルを`rg`で再検索する。

   ```text
   git status --short
   git rev-parse HEAD
   rustc -Vv
   cargo -V
   ```

3. 担当RFに必要な先行作業が、どのcommit・テスト結果で完了したか確認する。基準HEAD以降に実装が変わっていれば、当該節の現状説明と差分を先に記録する。既存のユーザー変更を上書き・巻き戻ししない。独立checkoutを使う場合は、未commit差分を比較対象に含めるか明示する。
4. 変更範囲、依存、確認する入力・出力・不変条件、必要なOS、計測IDをPR単位で確定する。無関係な型整理や依存更新を同じPRへ混ぜない。共有ファイルの並行編集は避け、先行PRのAPIが確定してから後続作業を始める。
5. 関連する既存テストと基準計測を行う。失敗・skip・0件・環境不足は修正前の状態として区別する。実行できないOS経路は未検証として残し、その経路を含む移行の完了条件を下げない。

基準時点の証拠は次の範囲に限る。前回レビューのWindows実行では計2,681件が成功し、`audit_reopen_e2e`は0件だった。別途の既定featureの一覧取得ではlib 2,513件＋integration 740件＝3,253件が登録されていた。後者は`--list`の結果であり実行成功ではない。監査分類とDNS重複予約は現行ライブラリで再現済み。監査の分岐飢餓は同じTokio版の最小モデルで確認した段階のため、RF03では製品writerで再現を固定する。

### 0.2 PRを進める単位

- 挙動の修正、性能改善、テストの移動・削除を別PRにする。RF00／RF-T00の関連基準が取れれば、RF01〜RF03は残りの全測定やテスト整理を待たず着手できる。
- RF05bの前にRF-T01のschema検証、RF09の前にRF-T02を完了する。RF-T03のInspector移行はRF10-INSPECTの解析変更完了後に実施し、変更済みコードで新targetの72ケースがpassすることが移行の完了条件である。各節の直接依存も満たす。
- 新しいケースが必要なのは、未検証の保証、新しい失敗経路、今回修正する不具合を捉える場合である。実装の形を写すだけのテストや、全ケースへ同じ故障注入を追加しない。削除時は旧assertionと残存assertionの対応を残す。
- 追加する型・helper・cacheは担当モジュール内に閉じ、テスト都合で公開APIを拡張しない。標準ライブラリと既存依存を優先し、新規依存やFFIが必要なら[開発方針](development.md)に従って根拠を記録する。
- 日本語文書はUTF-8・BOMなし・LFで扱う。文字コード問題が疑われるファイルは編集前にバイト単位のバックアップを作り、原文確認なしに本文を再生成しない。PowerShellでの読書きは文字コードを明示し、保存する差分と保存後のencodingを確認する。

### 0.3 担当作業への入口

| 系列 | 手順 |
|---|---|
| 基準取得 | [RF00](#rf00)・[RF-T00](#rf-t00) |
| 正しさの修正 | [RF01 拒否分類](#rf01)・[RF02 DNS予約](#rf02)・[RF03 監査順序](#rf03) |
| 要求とpolicy | [RF04 解析共有](#rf04)・[RF05a policy準備](#rf05a)・[RF05b schema再利用](#rf05b) |
| 監査とDNS | [RF06 writer](#rf06)・[RF07 DNS索引](#rf07) |
| 構造整理・追加改善 | [RF08 観測](#rf08)・[RF09 起動責務](#rf09)・[RF10 個別改善](#rf10) |
| テストの整理と修正 | [RF-T01 重複](#rf-t01)・[RF-T02 成功判定](#rf-t02)・[RF-T03 target統合](#rf-t03) |
| テスト・CI性能 | [RF-T04 fixture](#rf-t04)・[RF-T05a 実行0件](#rf-t05a)・[RF-T05b CI集約](#rf-t05b) |

## 1 共通の保証・検証・測定

### 1.1 維持する条件

| 対象 | 維持する契約 |
|---|---|
| 認可 | deny優先、server binding、未指定と明示的な空allowの区別、既存の許可・拒否結果 |
| MCP | raw ID、数値IDの精度、重複キー拒否、対応version、MRTR、内部IDの秘匿、stdoutの用途 |
| tools/list | advertised全体を検証してから表示を絞る。再検証中の拒否と、転送直前の世代確認を残す |
| セッション | confused deputy、trajectory、キャンセル後の未確定実行状態、件数・バイト上限 |
| 実行対象 | 開いた対象と実行する対象の同一性、spawn直前の確認、必要期間のpin保持、環境変数制限 |
| 監査 | 永続化成功前に保護対象を転送・公開しない。失敗ラッチ、ファイルと名前の一致、親ディレクトリ同期、回転順序 |
| DNS権限 | 名前別TTL、protocol・port、TTL短縮、commit前の不可視性、トークン別rollback、資源上限 |
| OS管理 | cgroup・Job・PID namespace等の子孫管理、ACL復元、ハンドル回収、OS別shutdown動作 |
| 観測と解析 | intentとobservation、Unknownと成功、Partialと完全解析を区別する |

変更前後で比較するのは正常応答だけではない。拒否理由、監査分類、終了コード、失敗する段階、イベント順序、ファイル・子プロセス・権限の残存も含める。時刻やUUIDは比較時に対応付けるが、親子IDやreportとの相関関係は検査する。

### 1.2 回帰テスト群と必要環境

| 群 | 既存targetと追加する検査 | 必要環境 |
|---|---|---|
| T-BASE | `cargo fmt --all -- --check`、`cargo clippy --locked --all-targets -- -D warnings`、fuzz packageの`cargo clippy`、`cargo test --locked --lib --bins --features fuzzing`、`module_layering`、`docs_check`、`capability_matrix`、`manifest_fixtures`、`common_kdl`、警告をエラーとする`cargo doc --locked --no-deps`。[pr-checks.yml](../.github/workflows/pr-checks.yml)の検査を包含する | 変更対象OS。汎用処理は対応OSで確認 |
| T-DOC | `cargo test --locked --test docs_check`。文字コード・リンク・anchorを確認 | 文書だけの変更でも実行 |
| T-PROTOCOL | `mcp_wire_e2e`、`tool_enforcement_e2e`、`protocol_versions`、`manifest_fixtures`、checker・session・schemaのlib tests。ID／重複キー／MRTR／世代競合の差分試験を追加 | Linux・Windows・macOS、固定Python fixture |
| T-POLICY | `kdl_policy_e2e`、`policy_check_e2e`、`manifest_fixtures`、policyのlib tests。KDL再出力・hash・binding・provenanceの差分 | 対応OS、必要なPython fixture |
| T-AUDIT | `audit_durability_e2e`、`audit_reopen_e2e`、`denial_audit_e2e`、audit lib tests。飽和・回転・disk full・writer終了・ACKの試験を追加 | 共通試験は対応OS。reopen E2EはLinux／macOSで実行 |
| T-DNS | `dns_gate_e2e`、allowlist lib tests。予約上限と参照モデル試験。利用箇所変更時は`unotify_e2e`、`ebpf_e2e`、`linux_mechanism_e2e`、`macos_proxy_e2e` | mock DNSは各OS。kernel連携は該当する実機と権限 |
| T-REPORT | `plan_report_e2e`、`capability_matrix`、`diagnostics_e2e`、`policy_check_e2e` | 対応OS。観測生成側の実行環境も必要 |
| T-LAUNCH | `workload_hash_e2e`、`environment_e2e`、`path_resolution_e2e`、`integration`、`self_test`、Warden lib tests。対象のcontainer／VM／Windows isolation suites | nativeはLinux x86-64／AArch64・Windows・macOS。backendはテストmatrixの実機 |
| T-FUZZ | 既存の`framing`、`jsonrpc`、`dnsgate_wire`、`namespaced_packet`。変更した入力境界のseed再現と既存coverage gate | Linux。namespaced packetはLinux固有 |
| T-INSPECT | RF-T03で同じ72ケースを移した`inspector_contracts`とinspector lib tests | fixture解析はhost非依存 |

対象ごとの短い確認を開発中に行い、PRの最後にT-BASEと影響群を実行する。広い結合や共通起動処理を変更したPRとリリース候補では、`cargo test --locked`を含む既存の全検証手順を実施する。性能比較をdebugテストの所要時間で代用しない。

例えばRF04のローカル確認は、T-BASEに加えて次を実行する。これは既存targetだけで実行できる。

```text
cargo test --locked --test mcp_wire_e2e --test tool_enforcement_e2e --test protocol_versions --test manifest_fixtures
```

RF03・RF06は次を実行し、Windowsの結果だけでreopen完了とはしない。

```text
cargo test --locked --test audit_durability_e2e --test audit_reopen_e2e --test denial_audit_e2e --test dns_gate_e2e
```

最終受け入れでは必要なfixtureと権限を用意し、`MCP_WRIT_REQUIRE_E2E_TESTS=1`、container用の`MCP_WRIT_REQUIRE_CONTAINER_TESTS=1`、実サーバー用の`MCP_WRIT_REQUIRE_SERVER_TESTS=1`、VM／Windows機構用の個別ゲートを、[test matrix](test-matrix.md)の対象に従って使う。環境変数は実行プロセスの範囲だけに設定する。

0件、skip、unavailable、ignoredを成功件数に加算しない。ゲートの有効化だけでは`cfg`で消えたtargetを検出できないため、OS・target別に期待する実行有無も確認する。必要環境がない場合は未検証として残し、その経路の変更を完了扱いにしない。通すためにsandboxを弱めない。

既存のPR checks・手動workflow・release検証を利用する。計測用の手動実行や記録は追加できるが、無関係なworkflowのscheduleや自動起動条件は変更しない。RF09の共有起動変更ではcontainer、Windows Sandbox、WSLC、Kata、Apple container、Hyper-V等の実際に変更された利用経路を網羅し、Go fixtureの互換性確認も維持する。

### 1.3 コマンドの実行と結果の扱い

コマンドはリポジトリルートで実行し、各コマンドの終了コードを確認する。並べて実行して最後の成功だけを記録しない。T-BASEの基本コマンドは次のとおり。

```text
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo clippy --locked --all-targets --manifest-path fuzz/Cargo.toml -- -D warnings
cargo test --locked --lib --bins --features fuzzing
cargo test --locked --test module_layering --test docs_check --test capability_matrix --test manifest_fixtures --test common_kdl
```

T-BASEは[pr-checks.yml](../.github/workflows/pr-checks.yml)の検査を包含させる。fuzz packageは`default-members`外にあり、通常のclippyでは検査されない。fuzz façadeの単体テストは`fuzzing` featureを有効にしたときだけ登録される。PRゲートの構成を変えた場合は本節も合わせる。

T-DOCは`cargo test --locked --test docs_check`。文書だけを変更するPRではこれと文字コード・差分確認を行い、製品の全テストは要求しない。T-BASEのrustdoc警告検査は、Bashでは次を実行する。

```sh
RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps
```

PowerShellでは既存の環境変数を保存し、実行後に戻す。

```powershell
$rfPreviousRustdocFlags = $env:RUSTDOCFLAGS
try {
    $env:RUSTDOCFLAGS = '-D warnings'
    cargo doc --locked --no-deps
    if ($LASTEXITCODE -ne 0) { throw 'rustdoc check failed' }
} finally {
    if ($null -eq $rfPreviousRustdocFlags) {
        Remove-Item Env:RUSTDOCFLAGS -ErrorAction SilentlyContinue
    } else {
        $env:RUSTDOCFLAGS = $rfPreviousRustdocFlags
    }
}
```

最終受け入れのE2Eでは、[test matrix](test-matrix.md)の前提を満たした対象環境で必須ゲートを有効にする。例えばT-PROTOCOLの次の呼出しは、Bashではその子プロセスだけへゲートを渡せる。

```sh
MCP_WRIT_REQUIRE_E2E_TESTS=1 cargo test --locked --test mcp_wire_e2e --test tool_enforcement_e2e --test protocol_versions --test manifest_fixtures -- --nocapture
```

PowerShellの同等例は次のとおり。他のゲートも同様に元の値を戻し、永続的なユーザー／マシン環境変数を書き換えない。

```powershell
$rfPreviousE2eGate = $env:MCP_WRIT_REQUIRE_E2E_TESTS
try {
    $env:MCP_WRIT_REQUIRE_E2E_TESTS = '1'
    cargo test --locked --test mcp_wire_e2e --test tool_enforcement_e2e --test protocol_versions --test manifest_fixtures -- --nocapture
    if ($LASTEXITCODE -ne 0) { throw 'protocol E2E failed' }
} finally {
    if ($null -eq $rfPreviousE2eGate) {
        Remove-Item Env:MCP_WRIT_REQUIRE_E2E_TESTS -ErrorAction SilentlyContinue
    } else {
        $env:MCP_WRIT_REQUIRE_E2E_TESTS = $rfPreviousE2eGate
    }
}
```

filter付き実行は事前に同じfilterで`-- --list`を確認し、期待する名前が登録され、実行時も0件でないことを確かめる。`--exact`を使う場合は完全修飾名を指定する。一覧の取得を回帰試験の代わりにしない。`cfg`による対象外と関数内skipは別に数える。RF-T02以前のWindowsの早期return等はゲートだけでは捕捉できないため、probeの実行証跡を確認する。

T-FUZZは[fuzz manifest](../fuzz/Cargo.toml)と[fuzz workflow](../.github/workflows/fuzz.yml)の現行コマンドを確認し、変更した境界の既存seed・再現入力を実行する。架空のベンチtargetや未導入のツールを実行済みとして記録しない。RF00で計測targetを導入した時点で、その実在する名前とコマンドを記録する。

例えばLinuxでRF04のJSON-RPC境界を確認する場合は、現在のnoprop方式を使う。nightlyやcargo-fuzzへの移行は前提にしない。

```sh
cargo build --release --locked --manifest-path fuzz/Cargo.toml
mkdir -p .local/refactoring/RF04/fuzz-artifacts
timeout 120 ./target/release/jsonrpc --cases 50000 --seed 0x20261116 --crash-dir .local/refactoring/RF04/fuzz-artifacts
```

seedは再現可能な例であり、これ1本を全保証の根拠にはしない。既存の失敗入力は`--replay <実在する入力file>`で再現する。対象のcoverage gate、処理件数、終了コード、失敗・timeoutとartifactを保存し、timeoutを成功に読み替えない。`namespaced_packet`等の予算はworkflowの対象別設定に合わせる。

### 1.4 性能測定の実行手順

#### 比較方法

比較は同一host・CPU条件・OS・Rust toolchain・Cargo.lock・release profileで行う。M項目ごとの基準hostはRF00で固定し、あるhostで取得できない経路の値を別hostの値で代用しない。初期基準`23d8e82`と、各PRの直前親commitの両方を保存し、累積改善と当該PRの効果を区別する。既知の誤動作に依存した高速さを目標にせず、RF03後の監査改善はRF03を含む版を同じ永続化条件で比較する。

親版Aと候補版Bを別のcheckout・build出力先に用意し、予熱2回と測定10組を初期設定として、A→BとB→Aの実行順を交互にする。計測中にビルドや他の負荷試験を並行させない。短い処理は十分な回数をまとめて測り、空ループ・fixture生成・計測器のコストを分ける。要求単位のtail latencyを出す場合は到着時刻も記録し、待ち行列や拒否を測定から落とさない。

通常のRPC計測は各runで少なくとも10,000要求を目安にする。大きい入力やプロセス起動は処理量に合わせた標本数を事前に決め、少数標本からp99を主張しない。成功数、拒否数、タイムアウト数、監査drop数、投入負荷と完了負荷を併記する。セキュリティ検査や監査の無効化で得た値を製品の改善値にしない。

coldとwarmを区別する。OSのキャッシュを制御していない測定は「初回」またはwarmとして記録し、coldと呼ばない。DNS・サーバーは原則ローカルの固定fixtureを使い、外部サービスの揺れを混ぜない。実サーバーと実sandboxの測定は補完として別集計にする。

#### 計測IDと固定する入力

| ID | 固定する入力条件 | 主な指標 |
|---|---|---|
| M1 要求解析 | 1 KiB・64 KiB・1 MiB・既定上限10 MiB近傍。ASCII／日本語、深いobject、不正JSON、重複キー。session機能off／on、並行度1・16・64 | CPU時間、要求p50／p95／p99、throughput、allocation件数・bytes、ピークメモリ |
| M2 ポリシー準備 | tool数1・100・1,000。schemaなし／小規模／配列pattern／local ref／分岐、opaque有無。許可・拒否双方 | 準備時間、初回要求、定常要求、常駐・ピークメモリ、schema parse・regex構築回数 |
| M3 監査 | Buffered／EveryEvent、best-effort／fail-closed、Info／High／commit待ち。通常／飽和、回転・終了、遅いsink | RPCと独立heartbeatのtail latency、同期開始遅延・完了遅延、回転待ち、drain時間、drop、キューbytes |
| M4 DNS権限 | live件数0・100・1,000・16,384、期限切れ率0・50・100%、IP分散／集中、同一キーの並行予約、TTL更新 | 登録・lookup・commit時間、走査件数、lock保持時間、メモリ、期限管理の保持量 |
| M5 起動 | help／version／同期CLI、native run、guest runner。pinなし／あり、実行形式とpayload別、初回／warm | プロセス開始から最初の応答、spawn前準備、終了時間、ピークメモリ、残存プロセス・資源 |
| M6 inspector | 固定したELF／Mach-O、x86-64／AArch64、通常／文字列密集／syscall密集／打切りを起こす入力 | 解析時間、ELF parse回数、allocation、ピークメモリ、解析出力の差分 |
| M7 buildと配布 | 対応target別、同じsymbols条件。clean buildと一ファイル変更後build、各配布binary | build時間、実行file・配布archiveサイズ、起動と代表RPCの性能 |
| M8 テストとCI | 同じOS・Rust・feature・並列度・必須ゲート。整理前後で同じ保証集合。依存の取得条件とcache状態を固定 | test compile／link時間、warm実行時間、fixtureのrustc起動回数、CPU時間・ピークメモリ、CI総実行時間と完了までの時間 |

全条件の直積は実行せず、通常・高負荷・境界の代表ケースをRF00で固定する。allocation計測は利用可能なprofilerやテスト用計数器で時間計測と分離し、計測のためのunsafe実装追加を前提にしない。取得できない指標は未測定と記録する。RSS／working setは同じOS・同じ方式同士で比較し、OS間の数値を直接比較しない。M6の大入力はメモリに合わせて段階的に増やす。M7は他のPRの測定にrelease設定変更を混在させない。

M8は製品性能M1〜M7と別集計にする。空の専用`CARGO_TARGET_DIR`での`cargo test --locked --tests --no-run`と、一度ビルドした後の実行を分ける。fixtureの生成時間はtest buildに含まれるとは限らないため、実行中のコンパイルも数える。対応するOSで影響targetを単独・通常並列の双方で動かし、target統合による共有状態の干渉を確認する。RF-T02による実際の検証の追加コストは別記し、後続の高速化は同じ成功判定を備えた版同士で比較する。CIではqueue待ち、runner上の実行時間、重複jobの合計時間を分け、runner差だけによる改善を主張しない。登録数の削減率を速度向上率に読み替えない。

#### 採否と証跡

1. 機能・セキュリティの一致が先決であり、速度で失敗を相殺しない。RF01〜RF03の意図した修正だけは変更一覧に記録する。
2. RF00で同じ親版同士を比較するA/A測定を行い、指標別の揺れを記録する。暫定的に「3%とA/Aの絶対相対差の最大値の大きい方」を調査開始の帯域とする。初期設定の10組では95パーセンタイルが最大値と区別できないためである。A/Aを20組以上取った場合は、最大値の代わりに95パーセンタイルを使える。これは許容する性能劣化率ではない。帯域が10%を超える環境は安定化して取り直す。
3. 性能PRでは主指標を測定前に一つ以上指定する。親候補のペア差と95%信頼区間、絶対差と相対差を保存し、改善が誤差と区別できることを確認する。信頼区間は独立に反復したA/Bのrunペアを単位に計算し、同じrun内の各要求を独立な反復と数えない。主要ケースで5%以上の改善を調査目標にできるが、達成を約束した値や全処理共通の合否条件にはしない。
4. 小入力、拒否経路、メモリ、起動、終了も確認する。再現する後退があれば、保持方法・共有方法・実装を見直す。差が不明確なら、性能改善を達成した扱いにせず追加計測または保留にする。
5. 正しさの修正は必要な動作を満たすことが受け入れ条件となる。定期fsyncを実際に行うことで生じるI/O等は修正のコストとして記録し、後続の性能PRを同じ保証の版同士で比べる。保守性PRには速度向上を要求せず、検証済みの非後退と責務の明確化を求める。

測定結果はローカルでは`.local/refactoring/<RF番号>/<run>/`等に保存する。A/B用の別checkoutにはgitignore済みの`.local/`と`AGENTS.md`が存在しない。証跡は主checkoutの`.local/refactoring/`へ絶対パスで保存し、適用規則も主checkoutのものを確認する。commit、実際の差分、環境、build引数、fixture hash、seed、負荷・標本数、元の時間列、集計、失敗・skip理由を残す。比較用の元データを残したうえで、共有する集計をPRに添付する。CIの証跡はartifactとして保持する。

### 1.5 入出力と仕様変更の管理

| 項目 | 本計画での扱い |
|---|---|
| 内部関数 | 検証済みview、実行用policy、型付き拒否・観測情報への変更を許容 |
| MCP原文とID | 維持。JSON-RPCを別形式へ変換しない |
| KDLとpolicy hash | 維持。準備済み索引やhash mapの順序を出力・digestに混ぜない |
| 監査JSONLとreport | schema・フィールド・秘匿を維持。RF01の分類修正とRF03の正しい処理順序は修正として記録 |
| DNS予約 | RF02で従来誤って拒否した同一キー予約を受理する。TTL・scope・監査条件は維持 |
| schemaの早期拒否 | 本計画の最初の移行では行わない。必要なら挙動差を列挙した別PR |
| protobuf・依存置換・panic方式 | 今回の必須範囲に含めない。別の根拠と測定がある場合に評価 |

外部のエラー文、終了コード、オプション、ポリシー意味を変更する必要が出た場合は、対象と実例をPRに列挙し、英語・日本語の利用文書を同時に更新する。機能維持の条件に反する変更を、内部リファクタリングとして混ぜない。

## 2 製品実装手順

各項目は未実施の作業として記す。ソース参照は策定時の入口であり、着手時には先行PR後の呼出元を再検索する。新しい型・targetの名称は案であり、既存のAPIとして扱わない。T群・M項目・共通完了条件は第1節と第4節に従う。

<a id="rf00"></a>

### RF00 基準取得と比較手順

直接依存: なし。優先度: 最初。RF-T00を同時に実施する。全M項目の完了をRF01〜RF03の着手条件にせず、各修正に必要な入力と観測を先に固定する。

**目的:** 製品の挙動を変えず、同じ入力・保証・環境で親版と候補版を比較できる状態を作る。

**現状・主な変更先:** [Cargo.toml](../Cargo.toml)、[tests/fixtures](../tests/fixtures)、[test matrix](test-matrix.md)、[開発方針](development.md)。包括的な比較ベンチは未整備である。既存fixtureを優先し、計測targetと記録様式を必要な範囲に追加する。

**タスク**

- [x] `git status`・HEAD・toolchain・Cargo.lock・OS・CPU・features・build引数を記録し、ユーザーの既存差分と今回の変更を分離する。初期基準`23d8e82764d3428e5f4bf719b3eba822c582cba1`と、着手PRの親commitの両方を特定する。 → `.local/refactoring/RF00/run-2026-11-17-01/env.md`（着手時 `git status` は空、`23d8e82` と親 `05f10bf` を特定）
- [x] 第1節のM1〜M8から当該PRの主指標と代表入力を選ぶ。正常・拒否・上限近傍を含め、入力hash、乱数seed、並列度、成功／拒否／timeout／dropの集計方法を固定する。 → `aggregation.md`（主指標 = M1 verdict・内部計数、M3、M4、M5；入力hash・seed `0x5eed_0001`・集計ルールを固定）
- [x] M項目ごとに基準hostを固定して記録する。Unix専用のreopen（M3）、kernel連携を含む経路（M4）、OS別の起動（M5）はWindows機だけでは取得できないため、対象OSのhostを指定する。hostを用意できないM項目は未測定として残し、別hostの値で代用しない。 → `env.md` の host 表、`aggregation.md` の未測定項目
- [x] 安定版Rustで動く`harness = false`の計測target等を用意する。`[[test]]`として登録すると[開発方針](development.md)の標準検証`cargo test --locked`で毎回実行されるため、`[[bench]]`にするか、fuzz packageと同様に`default-members`外のworkspace memberにする。まず`std::time::Instant`、`std::hint::black_box`と既存依存で構成し、必要になった計測ライブラリだけ追加評価する。計測のためだけに製品の公開APIを広げたりunsafeを追加したりしない。 → `bench/` package（default-members 外・`[[bin]]`×5・既存依存のみ）
- [x] 内部計数（parse・重複キー検査・regex構築の回数、走査件数、lock保持時間、同期開始遅延等）の取得手段を、計測targetの実装前に決めて記録する。候補は、`cfg(test)`に限定した計数器と、既存の`fuzzing` featureと同じ形で非default featureの背後に置く計測用façadeである。どちらの場合も既定buildの公開API・挙動・性能を変えず、`module_layering`を満たす。取得手段を決められない指標は未測定として残す。 → 非default feature `measure` + `src/measure.rs` façade を選択し `env.md` に記録
- [x] 第1節のA/A・A/B手順に従い、親候補別のcheckoutとbuild出力先で実行する。実際に追加して動かしたコマンドを文書化し、存在しないbench名を既存手順として記載しない。 → `commands.md`（親 checkout `.local/refactoring/RF00/parent/`・分離 target dir）
- [x] RF01の監査分類、RF02の容量1の重複予約、RF03の継続負荷について再現入力を保管する。RF03は最小モデルだけでなく製品writerの経路を対象にする。恒常的に失敗するテストをRF00へ入れず、製品回帰テストと修正は各RFの同じPRに含める。 → `tests/fixtures/refactoring/rf01|rf02|rf03/`
- [x] RF-T00のtarget・登録名・実行条件・保証対応表を作り、M8のcompile／link・warm実行・fixtureビルド回数を取得する。`--list`を実行成功として数えない。 → `.local/refactoring/RF-T00/run-2026-11-17-01/inventory.md`
- [x] `.local/refactoring/<RF番号>/<run>/`等に元データ、環境、fixture、集計、比較判定、失敗・skip理由を保存する。共有する証跡の置き場とCI artifactの保持方法を決める。 → 本 run dir；共有証跡は PR 添付用の集計（`aggregation.md` 抜粋）と CI artifact は workflow の `*-evidence` upload 慣行に従う

**検証・計測:** T-BASEと追加した計測target。M1〜M8は対象PRに必要な項目から取得する。前回レビューのWindows 2,681件成功、一覧取得の3,253登録、過去資料の測定値は今回の基準値に転用しない。

**完了条件:** 別エージェントが記録したコマンドとfixtureから同じ比較を再実行でき、未測定項目が識別できる。新しいtargetは実行済みで、製品の許可・拒否・出力に差分がない。

**移行・戻し方:** 製品の形式変更はない。計測コードを戻す場合も、後続PRで使うfixtureと測定証跡は保持する。

<a id="rf01"></a>

### RF01 拒否理由の型付け

直接依存: RF00の関連fixture。優先度: A。

**目的:** 拒否文に含まれるユーザー入力によって監査分類やcorrection candidateの対象が変わる状態をなくす。認可結果とクライアント向け秘匿は維持する。

**現状・主な変更先:** [checker.rs](../src/auditor/checker.rs)の`PolicyViolation`、`validation_kind`、`client_reason`、`is_authorization_denial`、`is_denied_target`、[sub_policy.rs](../src/auditor/checker/sub_policy.rs)、[forward.rs](../src/auditor/proxy_c2s/forward.rs)。`validation_kind`は`reason.contains("path traversal")`等で分類し、他の判定もreasonの一致・接頭辞・接尾辞に依存する。

**タスク**

- [x] `PolicyViolation`の全構築箇所と4つの判定メソッドの全利用箇所を`rg`で列挙する。認可、入力検証、対象資源、セッション状態のどこで拒否が決まるかと、既存のwire・監査・reportへの反映を表にする。
- [x] 通常の許可範囲外パスに`path traversal`、引用符、既存の拒否理由と同じ末尾を含める再現ケースを作る。通常の資源拒否と本物のtraversalを別ケースにし、修正前の誤った分類を固定する。
- [x] `PolicyViolation`へ構造化した拒否種別と必要な対象情報を持たせる。生成側が意味を決め、分類側がreasonを再解析しない形にする。型名とvariantは棚卸しした拒否集合に合わせ、全エラー体系の刷新を同じPRへ広げない。
- [x] 表示用reasonを生成する処理と、wireへ出してよい情報を選ぶ処理を分ける。未知toolと非許可toolのクライアント向け理由は同じ文言に保ち、監査側の区別は維持する。
- [x] 監査イベント種別、認可拒否判定、correction candidateの選別を型情報へ移す。対象の綴りの不正、schema不一致、session拒否を、権限拡張で解消できる対象拒否へ混入させない。
- [x] 全構築元を更新後、reasonに対する意味判定が残っていないか再検索する。通常の表示・ログ文言を変更した箇所があれば、意図した監査分類の修正と分けて差分を説明する。

**維持する条件:** deny優先と既存の許可・拒否、未知／非許可toolのwire秘匿、表示文、report schemaを維持する。型付けに伴う公開JSONの追加や全エラー型の置換は含めない。

**検証・計測:** T-BASE、T-PROTOCOL、T-REPORT、`denial_audit_e2e`。通常のパス拒否、本物のtraversal、schema不一致、未知tool、非許可tool、trajectory／deputy拒否を比較する。M1の拒否経路で非後退を確認する。

**完了条件:** ユーザー入力の綴りで分類が変わらず、意図した外部差分が監査の誤分類修正だけである。認可結果・wire応答・correction candidateの除外規則を差分試験で説明できる。

**移行・戻し方:** データ形式の移行は不要。後続RF04の切り戻し時も本修正を保持する。本修正に回帰があれば、文字列分類へ機械的に戻さず、正しい分類を維持する最小修正を優先する。

<a id="rf02"></a>

### RF02 DNS重複予約の修正

直接依存: RF00の関連fixture。優先度: A。

**目的:** grant容量が埋まっていても、別トークンが既に予約している同一キーへの予約を新規キーとして拒否しない。

**現状・主な変更先:** [allowlist.rs](../src/dnsgate/allowlist.rs)の`register_staged_at`、`commit_staged`、`drop_staged`と同ファイルのtests。現在はlive grantとstagedのユニークキー数から容量を判断するが、今回追加するキーが別トークンの予約集合へ既に含まれる場合の扱いが不足する。データ構造の索引化はRF07へ分離する。

**タスク**

- [x] `max_grants = 1`、同じ名前・IP、異なる2トークンで`register_staged_at`を呼ぶ回帰試験を追加する。両方の予約成功と、commit前にliveへ出ないことを検査する。 → `allowlist::tests::staged_same_key_two_tokens_at_capacity`／`staged_same_key_two_tokens_one_live`
- [x] 現在の`GrantKey`の同一性に従って「既存live」「同じトークン」「別トークンに予約済み」「完全な新規キー」を区別し、新規容量の消費が必要な場合だけ上限判定する。protocol・portやTTLの更新意味は変えない。 → `register_staged_at`：live含有・同token inplace refresh・`staged_new` に既出のキーは上限判定を skip、新規キーのみ `live + staged_new >= max` で拒否
- [x] 片方をdropして他方をcommitする順序、逆順commit、既存liveキーへの更新、予約後の期限切れを検査する。あるトークンの取消しが他方の予約やliveを消さないことを確認する。 → `staged_same_key_drop_then_commit_and_reverse_commit`、`staged_refresh_of_live_key_at_capacity`、`staged_entry_expiring_before_commit`
- [x] 同じIPでも名前が異なるキーは別容量として扱い、新規キーの容量超過を拒否する。`is_allowed`、`snapshot_json`、`export_to`のいずれにも未commit予約が見えないことを確認する。 → `staged_distinct_key_at_capacity_refused`、`staged_grants_absent_from_export`
- [x] 呼出側が維持する同時問い合わせ・予約保持量の上限も確認し、ユニークキーだけを数える修正で無制限の予約保持を許さない。 → staged呼出元は`dnsgate::server::process_query`のみ、in-flightは`MAX_INFLIGHT_QUERIES=256`のsemaphore（namespaced経路は`GATE_INFLIGHT=64`）で上限、1tokenあたりのentry数は1応答のaddr数で有界、ユニーク非liveキーは`max_grants`以下を維持。`begin_staging` docに記録
- [x] 非stagedの`register_at`は容量判定でstagedを数えない。直接の`register`とstaged予約が同じ`DynamicAllowList`で混在しないことを呼出元の棚卸しで確認し、前提として記録する。混在する経路があれば、容量判定の扱いを本PRで決める。 → 棚卸し: 直接`register`はmacos_proxy専用リストのみ（`proxy.rs`）、stagedはgateのリストのみで混在経路なし。`register` docと`register_ignores_staged_capacity`に前提を記録

**検証・計測:** T-BASE、T-DNS。RF00で再現した容量1のケースが修正後に成功し、別キーの容量超過は失敗すること。M4の小規模登録経路で修正コストを記録するが、性能向上を採用条件にはしない。

**完了条件:** 同一キーの複数予約、各tokenのcommit／rollback、TTL・scope・不可視性・上限が両立する。意図した仕様差は従来誤って拒否した予約の受理のみ。

**移行・戻し方:** 保存形式の変更はない。RF07を戻す場合は本修正を含む構造へ戻す。本修正の回帰は保証を保つ最小パッチで対処する。

<a id="rf03"></a>

### RF03 監査の順序と公平性

直接依存: RF00の監査基準。優先度: A。

**目的:** 継続投入下でも定期flush／fsyncを開始でき、回転・終了要求が受付順に沿って処理されるようにする。

**現状・主な変更先:** [audit_log.rs](../src/audit_log.rs)の`log`、`log_ordered`、`log_committed`、`reopen`、`shutdown`、[writer.rs](../src/audit_log/writer.rs)の`file_writer_task`・`reopen_sink`。現在はイベントとreopenが別channelで、writerの`biased`な`select!`ではイベント受信が先に評価される。分岐飢餓は最小モデルで確認済みだが、製品writerによる回帰試験を本PRで成立させる。

**タスク**

- [x] 現行の受付・enqueue・永続化ACK・reopen・shutdownの順序を整理し、「受理済みイベント」と容量待ち／dropされたイベントを区別する。回転要求がどこまでの受理済みイベントを待つかを先に定義する。 → 受理=queue投入成功のみ（`log`はcounted drop、`log_ordered`/`log_committed`はbackpressure）と定義し、reopenは自アイテムのqueue位置より前に受理された全記録を旧sinkへ確定する。
- [x] イベントと回転・終了要求の受付順を一箇所で確定し、回転位置を順序上のbarrierとして表す。有界の制御容量を確保して、イベント容量が埋まっても制御要求を永久に投入待ちにしない。待機中のcancelや送信失敗で処理不能な順序の穴を作らず、queue容量・byte permitの解放を確認する。 → 単一`WriterItem`キュー、`event_slots`(4096)と`control_slots`(4)の独立枠。アイテムはsend完了時のみ存在し、permitはdequeue時(byte)／処理完了時(slot)に解放。
- [x] writerが一定件数を処理した時点または期限到達時に時計を確認するようにする。受信queueが空になることを同期開始の条件にしない。処理区切りの上限とflush／fsync期限の扱いをコードとテストで明確にする。 → `CLOCK_CHECK_RECORDS=32`件ごとの境界確認＋アイドル時のみ`sleep_until`起床。M3で継続投入下の同期開始遅延max 14.9µs（busy=12s変種max 6.5µs）を確認。
- [x] successful reopenはbarrier前の記録を旧sinkへ確定し、新sinkのmarkerと後続イベントの順序を保つ。reopen失敗・marker書込失敗・新旧sinkの同期失敗を区別し、既存のエラー優先順位と失敗ラッチを保つ。 → `FileSink::reopen`が旧世代flush+fsync+dir fsync→交換→新世代entry fsyncを一括実施。ErrBeforeSwap／ErrAfterSwap／marker失敗を`result.and(marker_result)`で区別（reopen側優先）。
- [x] テスト用の時計・sinkで連続投入、飽和、複数回転、回転中shutdownを決定的に再現する。時計とsinkの注入はランタイム非依存にし、`tokio::time`の一時停止等に依存させない。RF06で専用スレッドへ移した後も同じ回帰試験を使うためである。現行writerは`BufWriter<File>`と`tokio::time::interval`に直結し、`sink_entry_visible`はファイルと名前の一致を検査する。テスト用sinkで扱う範囲と、実ファイルのケースへ委ねる範囲を先に決める。単なるsleep後の件数検査ではなく、同期開始、barrier位置、marker、ACK、制御受付を観測する。 → `AuditClock`/`AuditSink` trait注入（製品=`TokioClock`+`FileSink`、試験=`ManualClock`+`FakeSink`）。`tests/fairness.rs` 17件でop列・世代・ACK・制御枠を決定的に観測。
- [x] 実ファイルの回転、disk full、書込失敗、名前差替え、親ディレクトリ同期、終了時drainを確認する。永続化ACKは書込・必要な同期・可視性確認のすべてが成功した後にだけ返す。 → `audit_reopen_e2e`（WSL、SIGUSR1・rename差替え・dir fsync）3/3、`audit_durability_e2e`（disk full latch・drain）4/4、sink/logger lib試験で実ファイル回転を確認。

**維持する条件:** 件数・byte上限、best-effort／fail-closed、Buffered／EveryEvent、High記録、失敗ラッチ、ファイルと名前の一致を維持する。受入条件は「期限到達後、次の有限な処理区切りで同期を開始する」であり、OS I/O停止中も5秒以内に同期が完了する保証ではない。workerの専用スレッド化や同期回数削減は本PRへ混ぜない。

**検証・計測:** T-BASE、T-AUDIT、T-DNS。Unix上の`audit_reopen_e2e`実行を必須とする。M3で同期開始遅延と完了遅延、制御待ち、queue bytes、drop、drainを別々に記録する。

**完了条件:** 継続負荷で同期開始が飢餓せず、reopen／shutdown順序と耐久ACKを製品経路で検証できる。正しく同期するために増えたI/Oは修正コストとして記録する。

**移行・戻し方:** 監査schemaは維持する。RF06以降の性能変更を戻すときも本修正を含む版へ戻す。順序やACKに回帰があればリリースせず、保証を維持する最小修正を行う。

<a id="rf04"></a>

### RF04 要求解析の共有

直接依存: RF01。優先度: B。

**目的:** C2S入口で検証したJSONの解析結果を後段へ渡し、同じ要求のparseと重複キー検査の繰返しを減らす。

**現状・主な変更先:** [proxy_c2s.rs](../src/auditor/proxy_c2s.rs)、[forward.rs](../src/auditor/proxy_c2s/forward.rs)、[proxy_wire.rs](../src/auditor/proxy_wire.rs)、[checker.rs](../src/auditor/checker.rs)、[checker/targets.rs](../src/auditor/checker/targets.rs)、[session.rs](../src/auditor/session.rs)と直接の抽出処理。C2S入口、`check_request`、`check_trajectory`、wire抽出関数等に`RawJson::parse`が分散する。

**タスク**

- [x] 通常要求、通知、MRTR、応答、壊れたframeの各経路を追い、parse・duplicate検査・ID抽出・method／tool抽出の呼出回数を基準化する。壊れた入力のID回復用scanを正常要求の解析と混同しない。 → 変更前のroute別`RawJson::parse`回数: 通知・C2S応答=1（gateのみ）。非tools/call許可要求=2（gate＋`request_state_over_cap`）。tools/call許可はsession無しで3（gate＋`extract_tool_name_from_line`(forward_allowed)＋`check_request`）、session有りで＋`extract_tool_name_from_line`(apply_session_gates)=4、trajectory有効で＋`check_trajectory`とその内部の`request_has_host_or_url`=6、`DeputyBinding::Use`該当で＋`extract_deputy_use_targets_rc`=最大7（trajectory成功・deputy-use通過で転送される場合も7）。tools/call拒否はさらに`extract_raw_id`（常時）と`request_state_over_cap`（dry-run時）の再parseを加算。dupkey拒否=gate parse＋`extract_raw_id`再parse、envelope不正（Malformed）=同様に最大2。S2C応答（追跡tools/call）=境界parse＋`RpcId::from_line`で2。route別回数は入力行のparseのみを数える——args_schema検証の`schema.parse`・regex構築・省略されたargumentsに充てる合成`{}`の`RawJson::parse`は、どのrouteの合計にも`json.parse.calls`計測にも含めない別計数とする。壊れたframeのID回復scan（`recover_id_candidates`・`rpc_id_from_raw_id`の合成`{"id":raw}`・oversize窓scan）と`answer_inflight_client_list`のdrain parseは回復処理として正常要求とは別に計上。変更後は構造検査へ到達する全routeでgateの1 parse＋1 dupkey走査を共有する。構文失敗（`FrameReject::Parse`）はdupkey走査へ進まず1 parse・0 scanで、dupkey拒否（`FrameReject::Checked`）とenvelope不正（`WireFrame::Malformed`）はどちらも構造検査を通った側で1 parse＋1 scanに含まれ、保持した`RawJson`からのID抽出のみで再parseなし。壊れたframeのID回復scanは従来どおり回復処理として別計上（下記measure試験はsession有りtools/call経路を実測）。
- [x] 原文frameを保持したまま参照できる検証済みviewを定義する。構築入口を構文・重複キー・深さ等の検証が完了した経路に限定し、未検証値を同じ型へ直接構築できない可視性にする。envelope objectであることの検査はconstructorの保証とは分け、view構築後の`classify_frame`側で実施する設計とする。 → `checker::VerifiedFrame<'text>`（`frame: &'text str`＋`json: RawJson<'text>`、両フィールドprivate）。唯一の構築入口`parse_and_verify`は1回の`RawJson::parse`＋`check_duplicate_keys_recursively`（深さ上限を含む）を通した値のみ生成し、拒否は`FrameReject::{Parse,Checked{json,reason}}`で返す（`Checked`はID回復用にparse済indexを保持）。envelope object判定は`classify_frame`/`check_request_verified`がview上で実施——つまり`[]`や文字列などの非object JSONは構築を通過し得る。`VerifiedFrame`が保証するのは「構文・重複キー・深さの検証済み」までで、envelope objectであることは保証しない。
- [x] method、raw ID、tool、arguments等の必要な参照をchecker・trajectory・deputyへ渡す。所有権と借用がasync境界を越えられる範囲を決め、借用維持のためにsession lockの保持期間を延長しない。 → `WireFrame<'a>`が`method: Cow<'a,str>`・`raw_id: &'a str`を借用し`classify_frame`で共有。`check_request_verified`・`check_trajectory_json`・`request_state_over_cap_json`・`extract_deputy_use_targets_rc`・`extract_tool_name_from_json`/`extract_raw_id_json`は全て`&RawJson`/`&VerifiedFrame`受取。`apply_session_gates`は`view.json()`をlock内の同期検査へ借用渡しするだけで、lock保持は検査区間のみ（`apply_response_session_updates`は分類済`&RpcId`を受け`RpcId::from_line`再parseを廃止）。
- [x] `check_request(line, policy)`等の既存単体検査入口が必要なら、parseして新入口へ渡す薄いwrapperとして残す。製品の正常経路では検証済みviewを使い、wrapperへ戻って二重解析しない。 → `check_request`/`check_trajectory`/`extract_deputy_use_targets`/`request_has_host_or_url`はparseして`*_json`/`*_inner`へ渡すwrapperとして`pub`維持（bench・legislator等のstandalone入口）。`request_state_over_cap`・`extract_tool_name_from_line`・`extract_raw_id`は`#[cfg(test)]`化。製品経路は`check_request_verified(view)`＋`check_trajectory_json`等のみでline wrapperへ戻らない。
- [x] 原文転送とraw ID表現を保ち、浮動小数化や再シリアライズで数値・エスケープを変えない。エラー経路・監査用文字列・内部ID秘匿も比較する。 → 転送はC2S passthrough経路で`view.frame()`（原文行をそのままwrite）。S2Cは別系統で、dispatcherが行をparseして各handlerへ渡し、応答系routeは受領行をそのままwriteするが、`tools/list`結果は検証後にフィルタ済みの内容で送出する。raw IDは`RawJsonValue::as_raw_str()`の原文スライスで`RpcId`正規化は相関用のみ、監査・応答組立はraw表現を維持。`mcp_wire_e2e`65件・`tool_enforcement_e2e`41件・lib 2559件・`module_layering`16件が全緑でwire出力・拒否文言・内部ID秘匿は不変。
- [x] tools/listの全advertised検証、再検証中の拒否、転送直前の世代確認を保持する。可変sessionの許可状態をviewへ固定して後続の確認を省略しない。 → `forward_allowed`のbusy gate（`list_verification_required`/`list_busy`）、`check_pass`後のadvertised検証、`arm_tools_list`・`register_and_forward_impl`内の転送直前の確認は不変——ただし責務は分かれる: `arm_tools_list`は`list_busy`ゲートをCASで取得するのみで世代は照合せず、tools/list転送は`expected_list_gen`を持たない。世代確認（`expected_list_gen`と`verified_tools.generation`の照合）は`register_and_forward_impl`が`list_epoch`保持下でtools/call転送の直前に行う。advertised検証でも`verified_tools`の同一ロック取得下で`generation==expected`と`names`所属を併せて評価するため、世代とメンバ集合は同一スナップショットから読まれ、片方ずつの読取りに跨がらない。atomicな`list_generation`ミラーは転送可否を制御しない。`apply_session_gates`は引き続き可変`SessionState`をlockしてtrajectory・deputy・pending登録を実施し、viewは検査への入力であって許可状態の固定には使わない。
- [x] 移行後に製品経路のparse呼出しを再計測し、不要になった中間Stringや二重検証を除く。S2C全体の刷新やRPCの形式変更へ範囲を広げない。 → `measure`試験`allowed_tools_call_runs_one_parse_and_one_dupkey_scan`が、`VerifiedFrame::parse_and_verify`構築＋`forward_allowed`（session有り・trajectory有効でsession gateも実施）の区間でparse1・dupkey1・childへの原文転送を、スレッドローカルの`CountWindow`で隔離して固定。計測対象はC2S入口`parse_and_verify`と`forward_allowed`までで、`classify_frame`と`c2s_*`ディスパッチは上流側（同一`RawJson`を共有する設計どおり）だが本試験はC2Sエントリポイント自体を通さず、全route実測ではない。`WireFrame`借用化で`method`/`raw_id`の中間`String`割当を撤去、`Malformed`経路の`extract_raw_id`再parseと`or_else`再parse、S2C `apply_response_session_updates`の`RpcId::from_line`再parseを除去。S2Cは最小修正に留め、wire形式・RPC形式は不変。M1のstandalone API計数（3 parse/行）はwrapper契約として基準維持。

**検証・計測:** T-BASE、T-PROTOCOL、T-FUZZの`jsonrpc`。重複キー（エスケープされた同名キーを含む）、深さ上限、数値／文字列ID、巨大整数、MRTR、欠落arguments、dry-run、list_changedと転送の競合、キャンセル後の未確定状態を差分比較する。M1でparse／duplicate検査回数、大小frameのCPU・allocation・tailを確認する。

**完了条件:** 解析回数が減り、既存の認可・session・wire・監査結果を維持する。改善が測定誤差と区別でき、保持frameの長寿命化によるメモリ後退がない。

**移行・戻し方:** 外部形式は不変。入口の共有をPR単位で戻せる構成にし、RF01の型付き拒否は維持する。比較用の旧実装を恒久的な製品分岐として残さない。

<a id="rf05a"></a>

### RF05a 実行用ポリシーの準備

直接依存: RF04。優先度: B。

**目的:** 同じセッションで不変のツール検索・opaque宣言の構築を要求ごとに繰り返さない。

**現状・主な変更先:** [policy/mod.rs](../src/policy/mod.rs)、[opaque.rs](../src/policy/opaque.rs)の`OpaqueMatcher`、[auditor/mod.rs](../src/auditor/mod.rs)の`Auditor::new`、[checker.rs](../src/auditor/checker.rs)、[sub_policy.rs](../src/auditor/checker/sub_policy.rs)、[checker/targets.rs](../src/auditor/checker/targets.rs)。checkerはtool配列の`any`／`find`を複数箇所で行う。`OpaqueMatcher::build`の呼出しは`sub_policy.rs`と`targets.rs`にある。準備済み表現は新設する内部構造であり、既存の型名を前提にしない。

**タスク**

- [x] load・検証・server bindingとAuditor生成の呼出順を追い、ツール集合が確定する地点を特定する。ポリシー生成・KDL出力・hash計算の利用側も一覧化する。 → 確定地点は`Auditor::new`（`src/auditor/mod.rs`で`PreparedPolicy::new`を一度だけ実行）。KDL出力・hash・provenanceの利用側は`document()`／`Deref`経由で不変の`Policy`を読む
- [x] 確定したポリシーから実行用表現を一度だけ準備する。ツール名から元定義を参照できる索引と、ツールごとのopaque matcherを構築する。可変OS状態やrequest／session状態は含めない。 → `src/policy/prepared.rs`新設：`PreparedPolicy`（文書所有＋`HashMap<Box<str>,ToolSlot>`索引＋`Vec<PreparedTool>`：opaque matcher・解析済み`side_effect`・解決済み`input_responses`）
- [x] 同じ文字列・ツール定義の多重保持を避け、共有が必要な箇所だけ`Arc`等を使う。索引の寿命を元定義の寿命に結び付け、policyの更新・再生成がある経路では古い準備結果を再利用しない。 → 複製は索引キーの`Box<str>`のみ（HashMapがVecから借用不可のため）。`Arc<PreparedPolicy>`をC2S／S2C・tools/listが共有。文書所有のため寿命は一致、swapは`set_policy`で全体再準備
- [x] checkerとtools/listの認可・可視性判定を同じ準備済み規則へ接続する。deny優先、未指定と明示的空allowの意味、server binding後の重複名処理を保存する。 → 両経路とも`ToolIndex`（`tool_is_allowed(&shared.policy)`等）。`ToolSlot{first,first_allowed}`がfind先頭一致とany(allowed)の非対称を保存。線形走査との判定一致は`auditor::checker::tests::prepared`・`policy::prepared::tests`で差分検証
- [x] 元文書、provenance、KDL出力、policy hashの生成は既存の意味と順序を維持する。hash mapの列挙順を外部の配列・文書・digestへ漏らさない。 → 索引は`.get()`参照のみで列挙しない。`policy::prepared::tests::document_forms_are_untouched`が`document()`・`to_kdl()`・`declared_servers()`の一致を検証
- [x] tool数1・100・1,000で準備回数と要求中の再構築回数を観測し、準備時間・常駐量と要求時間を対で測る。 → `bench`に`[[bin]] m2_policy`追加。`policy.prepare.calls`=iterations+1、`policy.opaque.matcher.builds`は準備フェーズのみ（`measure_requests`不変＝要求時再構築0）。release計測: prep p50 0.4µs/5.7µs/159µs、`estimated_resident_bytes` 839B/16.8KB/195.4KB、要求p50約128µsでtool数に依らず一定

検証結果: `cargo test --lib` 2,585件・`--features measure` 2,587件・統合テスト全pass（重複名・opaque重複／階層・資源形拒否・空allow・inherit／include／when・複数サーバーは既存スイートで確認）。`windows_sandbox_vm_e2e` 3件は`wsb`バイナリ未導入の環境不足で未検証として残す。RF04の解析共有（`VerifiedFrame`経路）は不変。

**検証・計測:** T-BASE、T-POLICY、T-PROTOCOL。複数サーバー、binding後のtool名、inherit／include／when、空allow、opaque宣言の重複・階層・既知資源形の拒否を検査する。M2で起動・初回・定常要求・常駐メモリを比較する。

**完了条件:** 実行中に不変な索引・matcherが一度だけ構築され、許可結果と文書・hashに差がない。要求処理の改善が起動・メモリの後退で相殺されていない。

**移行・戻し方:** 外部policy形式は変更しない。準備済み表現の内部利用を戻せる単位にし、RF04の解析共有は保持する。schema構築と起動全体の所有権変更は後続へ分離する。

<a id="rf05b"></a>

### RF05b スキーマの再利用

直接依存: RF05a、RF-T01のschema assertion確認。優先度: B。

**目的:** 解決済みschema・参照先・patternを再利用し、評価の意味と資源上限を変えずに要求ごとの構築を減らす。

**現状・主な変更先:** [schema_validator.rs](../src/auditor/schema_validator.rs)の`resolve_schema`、`validate_arguments`、`validate_value`、[schema_spec.rs](../src/schema_spec.rs)、実行用ポリシー準備処理。現状は`validate_arguments`ごとにschemaをparseし、到達したpatternを評価時にコンパイルする。branch・node・depth・数値計算のbudgetと、Fatal／通常不一致の区別がある。

**タスク**

- [x] 現行評価器の順序とエラーを固定入力で採取する。RF-T01で`additionalProperties`のどのキーを拒否したかを検査できる状態にし、弱いassertionを同等性の根拠にしない。
- [x] 通常KDL経路のロード済みschemaと、直接APIの`@file`経路を区別する。後者のCWD内制限、symlink差替え防止、サイズ上限、更新時の再読込意味を記録し、ファイルパスだけによる無期限cacheを導入しない。
- [x] 不変schemaを再利用可能な表現へ変換する。local `$ref`は参照先の索引で扱い、循環を再帰展開して保持量を増やさない。patternは同じschemaの同じ定義を再利用する。
- [x] 構築処理の入力bytes・ノード数・保持メモリの境界を定める。従来受理したschemaを新しい準備上限で拒否しないよう、必要なら意味を保つ遅延構築を使う。同等性を保てない上限変更はこのPRから分離する。
- [x] 評価順序、最初のエラー、Fatalと通常不一致、エラー発生段階を維持する。従来到達しない分岐の不正pattern等を起動時に一括拒否せず、評価時に同じ結果となる不正ノード表現等を用いる。
- [x] branch・node・depth・`multipleOf`等の計算budgetは要求ごとに初期化し、cache済み構造を通っても必要な消費を行う。評価済み結果を入力間で無条件に再利用しない。
- [x] `anyOf`／`oneOf`／`allOf`、循環・不正参照、未知keyword、`uniqueItems`、数値同値、`multipleOf`、欠落argumentsの空object扱い、入力上限を旧評価器と比較する。旧評価器は比較用のテスト範囲に一時保持し、製品の二重実装を解消する。
- [x] schema parse・regex構築回数、準備コスト、初回要求、定常要求、メモリを比較する。遅延構築する場合は同時初回要求の重複構築や同期待ちも測る。 → prepared側の常駐量は`estimated_resident_bytes`の値で、lazy memo充填前の構造的推定（コンパイル済みregexプログラムとマッチ用スクラッチ領域は含まない）。warm済み常駐メモリの実測値としては扱わない

**維持する条件:** JSON Schemaの対応範囲、`format`等のannotation扱い、既存のエラー文・順序・タイミング、MRTRの`inputResponses`をarguments schemaへ混ぜない条件を保つ。起動時一括拒否やファイル更新意味の変更を最適化として混入させない。

**検証・計測:** T-BASE、T-POLICY、T-PROTOCOL、schema単体テスト。M2でschemaなし・小規模・配列pattern・local ref・分岐・不正schemaを比較する。

**完了条件:** 固定入力の判定・最初のエラー・budget境界が一致し、構築回数と主指標が改善する。起動・初回・常駐量に説明できない後退がない。

**移行・戻し方:** 準備済みpolicyのschema部分を独立して戻せるようにする。RF05aの索引とRF-T01の正しいassertionは維持する。外部schemaのmigrationは発生させない。

<a id="rf06"></a>

### RF06 監査writerの専用スレッド化

直接依存: RF03。優先度: B。

**目的:** 同期ファイルI/Oが非同期workerを占有する状態を避け、監査と無関係なタスクの遅延を減らす。

**現状・主な変更先:** [audit_log.rs](../src/audit_log.rs)、[writer.rs](../src/audit_log/writer.rs)、sinkハンドル、shutdown待機部分。現行file writerは`tokio::spawn`されたasync task内で同期書込・`sync_all`を行う。tracing sinkは別経路なので、durable file sinkと同じ保証だと扱わない。

**タスク**

- [x] RF03後の受付順、制御barrier、byte permit、ACK、失敗ラッチ、停止手順を基準にする。writer所有物とasync側が必要とする結果を列挙する。 → `WriterEnd`（`audit_log.rs`）：file sink=`Thread(FileWriterSpawn{join,ticker,done})`、tracing=`Task(JoinHandle)`。writer所有物はsink・BufWriter・deadlineを`WriterCore`内に閉じ、async側の結果は完了oneshot・reply/ack・`writer_failed`ラッチのみ
- [x] file sink・writer buffer・同期I/Oの所有権を一つの専用スレッドへ移す。イベントごとにスレッドやblocking taskを生成せず、loggerの寿命とwriterの寿命を対応付ける。 → `spawn_file_writer`＋`file_writer_thread`：`std::thread`を1本/logger（`mcp-writ-audit`名）で生成し`rx.blocking_recv()`でdrain。`WriterCore`は無改変で順序・耐久判定を共有
- [x] async側は有界受付と完了通知を使い、writer終了待ちの同期joinで実行workerをブロックしない。既存のbackpressureとpermit解放を維持する。 → `FileWriterSpawn.done`（oneshot）を`shutdown()`が`(&mut spawn.done).await`で待機。`JoinHandle`はdetachのみで同期joinなし。queue・permit会計は非改変のためbackpressure・permit解放は同一セマンティクス
- [x] 受付停止 → 受理済みqueueのdrain → 最終同期・可視性確認 → ハンドル解放 → 終了結果通知の順を明示する。送信者がすべて切断した場合と明示shutdownの双方を扱う。 → `file_writer_thread`：channel close→`drain_finish`（最終flush+fsync+必要時dir sync+`entry_visible`）→`drop(core)`/`drop(rx)`→`done_tx.send`の順。明示shutdownは`tx`のtake、自然終了は全sender切断。`AuditLoggerInner::drop`も同じclose経路
- [x] writerの異常終了、未完了ACK、回転中shutdown、低速sink、送信者cancelを検査する。失敗が全待機者へ伝わり、未同期ACKが成功にならないことを確認する。 → `WriterFaultGuard`（panic unwind中に`FailureFlag::set`→`failure_watch`全購読者へ伝播）＋新規試験`test_writer_abnormal_exit_reports_failure`・`test_shutdown_waits_out_in_flight_io`・`test_cancelled_shutdown_resumes_the_wait`・`GateSink`/`write_gate`/`sync_gate`による低速sink。未完了ACKはcoreと共にdropされwaiterはfail-closedで`AuditUnavailable`
- [x] 実行中のOS I/Oは任意に中断できない前提で停止遅延を報告する。timeoutで失敗ラッチを解除したり、未完了drainを成功にしたりしない。 → `AUDIT_DRAIN_NS`（`rx.is_closed()`初検出→`drain_finish`→ハンドル解放→`done`までの全窓）。`shutdown()`のdone待ちはtimeoutを持たず、未完了drainを成功として報告しない
- [x] RF03の順序・公平性回帰を、RF03で導入した時計・sinkの注入を変えずに新worker上で実行し、非監査heartbeat／RPCと監査同期・終了を別々に測定する。 → fairness試験を同一`ManualClock`/`FakeSink`で`spawn_file_writer`上に移植し24/24 pass。`m3_audit`へ`heartbeat_delay_ns`・`spin_delay_ns`・`--workers`追加、workers=1 every_eventでparent spin p50 35,096µs→cand 1µs。`audit.drain.ns`と非監査遅延は別集計 → `.local/refactoring/RF06/evidence.md`

**維持する条件:** 耐久ACK、親ディレクトリ同期、sink identity、失敗ラッチ、回転順序、drop／backpressure、全件drainを維持する。group commitや`--audit-sync`の同期頻度変更は含めない。

**検証・計測:** T-BASE、T-AUDIT、T-DNS、T-PROTOCOL。M3の通常・飽和・遅いsinkで非監査p95／p99、同期完了、drain時間を比較する。Unix reopen E2Eを省略しない。

**完了条件:** 同期I/Oがasync workerから分離され、同じ保証で非監査遅延が改善する。ACK・終了・回転・メモリの回帰がなく、異常終了を成功と報告しない。

**移行・戻し方:** RF03後のasync writerへ戻せる単位にする。永続形式や同期頻度は変更しない。稼働中writerの所有権を差し替えず、セッション停止とdrain後に切り替える。

<a id="rf07"></a>

### RF07 DNS権限の索引化

直接依存: RF02。優先度: B。

**目的:** IP判定時の全集合走査とstaging時の集合再構築を減らし、判定と監査情報を同じ状態から取得する。

**現状・主な変更先:** [allowlist.rs](../src/dnsgate/allowlist.rs)、[flow_gate.rs](../src/warden/flow_gate.rs)とgrantの直接利用箇所。allowlistは名前・IPのgrant集合を走査し、`FlowGate::verdict`は`names_for`と`is_allowed`を別々に取得する。stagingの容量確認も予約集合を構築する。

**タスク**

- [x] `register`・staging・commit・drop・revoke・expiry・snapshot・exportと全利用箇所を列挙し、ロック境界と名前・IP・qualifierの意味を記録する。 → op×lock×意味の一覧表と全consumer（gate staging系・FlowGate・unotify・namespaced stack・macOS proxy・ebpf snapshot・bench）を棚卸し → `.local/refactoring/RF07/run-2026-11-22-01/inventory.md`
- [x] IPから名前別grantへ到達できる索引を導入する。元のキー同一性と名前別TTLを保ち、同じIPの別名を一つのTTLへ潰さない。 → `Inner.by_addr: HashMap<IpAddr, HashMap<String, GrantEntry>>`（allowlist.rs）：キー同一性は (addr,name) のまま、各 `GrantEntry.expires` が名前別TTLを保持。`same_addr_names_expire_independently` が同一IPの独立失効を確認
- [x] 判定に使うcovered状態と監査用の名前集合を同じロック内のsnapshotから返す内部入口を用意し、FlowGate等の利用側を更新する。既存の名前の出力順・protocol／port・DNS64のjudged endpoint・literal IP専用拒否の意味を変えない。 → `grant_view`/`grant_view_at`→`GrantView{names,covered}`を単一ロック下で算出（`grant_view_of`）。`names`は`names_for`と同じソート順、`covered`は`is_allowed`と同じ答え（差分テストが両者一致を確認）。利用側更新：`FlowGate::verdict`、`unotify::Grants::view`、`supervisor`。`judged_endpoint`・`verdict_literal`（macOS）は非改変。全lookupの基準時刻をロック取得後に統一
- [x] stagingにはキーごとの予約数を持たせる。token別rollbackとliveへの昇格に合わせて計数し、RF02の同一キー予約を維持する。commit前はlookup・snapshot・exportから不可視にする。 → `staged_counts: HashMap<GrantKey, usize>`（キー毎のhold参照数）＋`staged_new`（非live予約の逐次カウンタ）で旧`staged_new`集合のper-call再構築を置き換え。`note_live_inserted`/`note_live_removed`/`release_staged_hold`が stage/commit/drop/reap/revoke の各遷移で計数を整合。RF02テスト（`staged_same_key_*`・`staged_distinct_key_at_capacity_refused`・`staged_entry_expiring_before_commit`）全てパス、commit前の不可視性も`staged_grants_are_invisible_until_commit`/`staged_grants_absent_from_export`で維持
- [x] IP索引と予約計数を先に独立コミットにし、その後、期限キュー等の期限管理案を測定して選ぶ。期限キューを使う場合は世代を照合し、古い期限で更新済みgrantを削除しない。 → git非操作方針により単一コミット `07e3978` だが、索引＋予約計数と期限管理は論理分割可能として戻し方を明記（notes.md「コミット分離」節：期限ヒープ除去は`reap_expired`→`retain`復帰で索引側を維持したまま可能）。期限キューは世代スタンプ付き`DeadlineHeap`（`push_deadline`発行、`reap_expired`が世代不一致popをstale skip）。`stale_deadline_never_reaps_refreshed_grant`がTTL短縮・延長双方で古い期限による誤削除がないことを確認
- [x] 古い期限要素の保持が更新回数に比例して増えないよう、有界化または再構築条件を入れる。lookupでも現在時刻とexpiryを判定し、掃除の遅れを権限延長にしない。 → `compact_deadlines`：`deadlines.len() > max(2*live_total, DEADLINE_REBUILD_FLOOR)` で世代一致要素のみへ再構築。新gauge`DNS_DEADLINE_ENTRIES`で保持量を計測可能化。lookup・snapshotは`expires > now`を都度判定し、基準時刻は全てロック取得後。`deadline_heap_stays_bounded_under_update_churn`（600更新でbound+1以下）・`deadline_heap_compacts_on_commit_and_revoke`・`grant_expires_at_its_exact_deadline`が確認
- [x] 単純な参照モデルとseed固定のregister／stage／commit／drop／expire列を比較する。参照モデルは製品へ入れず、同時キー更新、期限ちょうど、TTL短縮、capacity回復を検査する。 → 旧フラット実装を再現したtest-only`RefList`に対し、`indexed_state_matches_flat_reference_model`がseed`0x9E37_79B9_7F4A_7C15`・600ステップのop列を両者へ適用。各ステップ後に`assert_bookkeeping`で`live_total`/`staged_new`/`staged_counts`/deadlineカバレッジを検査し、全addr×(proto,port)グリッドで`grant_view_at`と参照`view_at`を比較（期限ちょうど・TTL短縮・同時キー更新・capacity回復を含む）
- [x] live件数0・100・1,000・16,384、IP分散／集中、期限切れ率、反復更新でCPU・走査数・lock時間・保持量を測る。IP集中時のコストはそのIPの名前数に依存すると明記する。 → `m4_allowlist`の`SCENARIOS`行列（live_0/100/1k/16k・concentrated_16k names_per_ip=64・expired_half/most・churn_1k/16k・staged_same_key）＋`fill_measure`/`lookup_measure`（`is_allowed`プローブ）/`lookup_view_measure`（呼出側と同じ`grant_view`複合プローブ、names収集・ソート込み）/`churn_measure`＋retained/peak bytes。期限切れシナリオはstagedミントでfill中のreapに触れず、保持数=要求数を`live_len`/受理件数のassertで検証。実測（is_allowed側）：live_16kでも~0.5 scan/lookup・p50 532µs（親版は4000×16384≈65.5M scan・全体wall p50比で≈68×）、集中時は当該IPの名前数(64)に依存、churn_16kでdeadline heap 32,764≤2×16,384の有界を確認 → `.local/refactoring/RF07/run-2026-11-22-01/notes.md`・`m4_candidate.json`

**検証・計測:** T-BASE、T-DNS。RF02の全ケース、同一IPの複数名、protocol／port、snapshot／exportを比較する。該当するLinux・macOSのflow利用経路も実機で確認する。M4を用いる。

**完了条件:** 同じ状態遷移に対する許可・拒否・監査用名前が一致し、検索とstagingの主指標が改善する。更新を繰り返しても保持量が無制限に増えない。

**移行・戻し方:** 索引・予約計数と期限管理を分けて戻せるようにする。RF02の修正は維持し、外部snapshot／export形式は変えない。

<a id="rf08"></a>

### RF08 観測事実の型付け

直接依存: RF00の関連基準。優先度: C。RF01とはコード上の依存がなく（RF01は`auditor/checker`系、本作業は`enforcement`と`warden/plan`）、並行できる。T-REPORTを比較する親版は揃える。RF09と同じファイルを並行編集せず、マージ済みのAPIを基準にする。

**目的:** 説明文を読み取って機械向けreportを決める処理を、型付きの観測事実からの生成へ置き換える。

**現状・主な変更先:** [model.rs](../src/enforcement/model.rs)、[summary.rs](../src/enforcement/summary.rs)、[warden/plan](../src/warden/plan/mod.rs)と実際の観測生成元。summaryにはLandlock適用状態を文字列prefixで分ける処理がある。

**タスク**

- [x] summaryがreason等の表示文字列を意味判定に使う箇所と、その生成側を一覧化する。まず該当項目だけに範囲を限定する。 → 意味判定は`EnforcementSummary::build`の`restriction`導出1箇所のみ（`reason.find(RESTRICT_SELF_REPORTED)`+prefix判定）。生成側は`warden/plan/linux.rs`のLandlock backed control observation。`weakened_os_tokens`等他箇所は`ControlState`参照で範囲外と確認
- [x] Landlockの完全適用・部分適用・未適用等の事実と、未観測／Unknown・失敗を表せる内部型を決める。OSから得ていない値をintentから補って成功としない。 → `enforcement::RestrictionLevel`（`FullyEnforced`/`PartiallyEnforced`/`NotEnforced`）＋`EnforcementObservation.restriction: Option<RestrictionLevel>`。`None`が未観測・`NO_RULESET`・`NOT_RUN`・不明コード・非Landlock機構をカバーし、`landlock_fact()`は`ApplySnapshot.landlock`の実測値のみ変換——plan intentからの補完経路は存在しない
- [x] 生成側で観測事実を持たせ、machine reportとhuman reasonをそこから別々に生成する。説明文の変更が機械結果に影響しないようにする。 → `linux_stage_outcome`が`(state, fact, reason)`を返し、factは`landlock_fact`、reasonは`RestrictionLevel::reason_marker()`が従来文言をそのままレンダリング。`enforcement::tests::summary_restriction_ignores_reason_text`で文言変更時の機械結果同一、marker風文字列のみではnullになることを固定
- [x] 既存のreportフィールド、値、順序が契約化されている出力、Unknown、降格、未適用、失敗を固定fixtureで比較する。時刻・UUIDは対応付け、親子IDやauditとの相関は検査する。 → `summary_to_json_shape`が`enforcement`memberのJSON形状・値・順序を固定。Linux観測側は`warden::plan::tests::linux_observations`の`restriction_of`でFULL→Verified+fact、PARTIAL→降格+fact、NOT_ENFORCED→NotApplied+fact、失敗stage→Failed+fact、`NO_RULESET`/`NOT_RUN`/record欠落・不整合→Unknown+fact無しを固定。reportとauditは同一`plan`/`observations`からの生成で相関は既存構造のまま。lib 2606件・`pr03_corpus_matches_reference`等の既存fixture全緑
- [x] 文字列分類を削除し、型未設定の分岐がUnknownまたは既存の失敗へ安全に落ちることを確認する。全control IDやJSON schemaの同時刷新はしない。 → `RESTRICT_SELF_REPORTED`/`LANDLOCK_*_ENFORCED`定数ごと削除しrgで残存0を確認。`landlock_fact`の`_`アームとrecord欠落・不整合の早いreturnは`None`→`restriction: null`。control ID・外部JSON・`enforcement.backend`値は不変

**検証・計測:** T-BASE、T-REPORT、生成側OSのT-LAUNCH。表示文だけを変えた入力で機械結果が同じことを検査する。変更箇所のreport生成とM5で性能非後退を確認する。

**完了条件:** 対象の機械分類が説明文から独立し、全既存report区分が維持される。未知状態を成功へ寄せるdefaultがない。

**移行・戻し方:** 外部JSONは変更しない。型付き事実とrendererを一緒に戻せる単位にする。RF01〜RF03の修正には影響させない。

<a id="rf09"></a>

### RF09 起動処理の責務分離

直接依存: RF05b・RF06・RF08・RF-T02。優先度: C。RF-T02でWindowsの起動失敗・ACL復元・子孫回収の検証が成立してから着手する。12月1日のHyper-V必須試験で子probeのAppContainer token・同じWarden Jobへの所属・通信拒否を同時に記録し、RF-T02の前提を確認した。共有起動経路の移行完了には下記の実機検証とM5の比較を要する。親終了後の子孫生存と回収は、今回のWindows専用試験で確認した。

**目的:** 準備済みpolicy、検証済みworkload、spawn結果、稼働sessionの責任と所有者を明確にし、共通の失敗処理を集約する。

**現状・主な変更先:** [runtime/launch.rs](../src/runtime/launch.rs)、[runtime/wait.rs](../src/runtime/wait.rs)、[runtime/lifecycle.rs](../src/runtime/lifecycle.rs)、[main.rs](../src/main.rs)、[mcp-secure-runner.rs](../src/bin/mcp-secure-runner.rs)、[container/runner.rs](../src/container/runner.rs)、必要なWarden呼出境界。共有`launch`はhostとguestから呼ばれ、resolve → verify → bind → reverify → spawnの順を持つ。既に`hash::VerifiedWorkload`があるため、同名の状態を重ねて追加しない。

**タスク**

- [x] `LaunchConfig`・`LaunchError`・launch結果の全呼出元を一覧化する。host、guest、選択されたnative機構、container／VM adapterのどこまでが同じ経路を使うかを図または表で示す。
- [x] resolve、verify、bind、直前reverify、sandbox準備、spawn、stdio取得、auditor開始、report公開、待機・終了の各段階を表にする。各失敗で子が起動したか、stdio公開済みか、audit／report、pin・ACL・子孫・一時物の所有者と回収者を記録する。
- [x] 最初のコミットは段階ごとの関数抽出に限定し、順序と入出力を保つ。次に準備済みpolicy・既存VerifiedWorkload・spawn後リソース・sessionの所有権を移す。差分が大きければPRを分けるが、各PRでhost／guest全呼出元をビルド・検証可能にする。（初回コミット `52e192e` には所有権変更と実機fixture変更も含まれ、「最初のコミットは抽出限定」という当初の手順からは逸脱した。この手順違反は取り消せないが、目的の所有権移行と呼出元のビルド可能性は達成した。）実装状態としては `144a3fd` でstage moduleへ分離し、起動準備を `PreparedLaunch` にまとめ、spawn後のpinと実行用一時ファイルを `Launched` の `SessionKeeps` に移した。`launch` は `PreparedLaunch::new` → `resolve_command` → `verify_and_bind` → `exec_spelling` → `spawn` → `into_session` の固定順で、hostとguestの双方が同じ経路を通る。
- [x] spawn境界の直前再検証とpin保持を実行経路へ結び付ける。型名で検証済みと呼ぶだけで確認を省略せず、Windowsではspawn後も必要な期間pinを保持する。
- [x] 共通の失敗report生成とcleanupを集約する。監査失敗、report書込失敗、stdio取得失敗のときに、既に起動した子を成功状態で残したり、二重にwait／releaseしたりしない。report書込の完了条件は**最終publication**に限定する: 起動直後の`write_guest_report`はhostが早期状態を読むbest-effort snapshotで、rename失敗はそのsnapshotが公開されなかったことを示すだけであり、最終report不在を意味しない。sessionはpinを所有する`wait_for_session_shutdown`へ進み、`ReportTarget::finish`が最終reportを公開できる。`finish`は最終reportのwrite失敗時にexit codeを1へ引き上げ、renameしない直接write経路で成功を返さない。launch error経路では`into_report`の失敗reportを`write_guest_report`できなくても`launch_failed_exit`が非零終了し、host側はreport不在＋非零を失敗として扱う。
- [x] Linux内部helperがruntimeのworker生成前に単一スレッドで起動する順序、hostとcontainer PID1のsignal処理差、ACL復元・Job／cgroup・ハンドル寿命を維持する。プロセス管理方式とsandbox選択アルゴリズムは変更しない。（本ブランチはUnixの子孫回収方式も変更した。現行では `main` が `namespaced-init`／`namespaced-probe`／`namespaced-cleanup-owner` をtokio runtime構築前にdispatchし、`ShutdownPolicy::{Host,Pid1Unix,Pid1NonUnix}` のsignal処理差も維持している。検証はOSごとに分散するmatrixで記録した: Windows hostでWindows backendとWSL2 Ubuntu x86-64、macOS hostでmacOS native・Apple container VM、さらにubuntu-24.04-arm CIでLinux AArch64。最終macOS確認は下記に記す。）
- [x] 段階表の失敗箇所を代表ケースで発生させ、旧新で外部結果と残存物を比較する。RF-T02の有効なprobeと子孫回収検証を使い、単にcargoの成功件数で保証しない。auditor relay起動失敗と実際のstdio取得失敗をRF-T06で誘発する。両方ともRF-T06へ引き継ぐ未検証であり、本項の検証済み件数に含めない。12月2日のRound 2で、Windows x86-64の17ケースとLinux x86-64の25ケースを親版 `7e258dd` と比較した（下記）。macOSでは個別A/B比較は行わず、SIGCHLD／自然終了のキー試験4件、`server.disconnected` の `reason=child_exited` 4/4、12月4日の現行結合で確認した。代表比較はWindows x86-64とLinux x86-64で完了している。
- [ ] 共通経路を使う変更対象backendの実機結果を揃える。未検証backendを残したまま共有経路の移行完了としない。変更対象はcontainer、Windows Sandbox、WSLC、Kata、Apple container、Hyper-V等のtest matrixで確認する。 → matrixはWindows側とmacOS側の実機検証を分担して揃えた。Windows側ではWindows Sandbox 32/32・製品起動4/4、Windows isolation 24/24、Hyper-V 17/17、WSLC 26/26、WSL2 Ubuntu x86-64のOCI 68/68・Kata 14/14を確認したが、これら4件のWindows backend結果は `50ff4e8` 系のRound 2最終ツリーまでの記録である。`f9e82f1` は `windows_profile.rs`・`windows_sandbox.rs`・discovery grantを変更しており、同headまたは無関係と示す記録はない。x86-64 LinuxはWindows側のWSL2 Ubuntuで確認済みである。macOS側では12月4日に当時のHEAD `f9e82f1` のmacOS nativeとApple container VMを確認した。Linux AArch64のnative実機run 47056638034は `43edfa5` の結果であり、`43edfa5..f9e82f1` の変更を覆わない。macOS上のApple container Linux aarch64 VMはguest VMであってnative host verificationには数えない。したがって `f9e82f1` 時点で「未検証backendなし」とは断定せず、本項は未完了のままとする。後続の `17d7fc8` でも、Windowsのdiscovery grantと終了検出を含む共有warden経路を変更した後にWindows Sandbox・Windows isolation・Hyper-V・WSLCを取り直した記録はない。

**レビュー指摘修正後の検証（2026-12-02更新）**

12月2日の追加レビュー28件の判定は `.local/refactoring/RF09/review-28-20261202/review-results.ja.md` に記録した。Windows Sandboxは必須VM試験32/32、最終版の製品起動4/4が成功し、終了後のVMは0件だった。途中の並行実行ではRPCのp95が47.697 msで1件失敗した。他のビルド・VM試験を終えて同じ20 ms未満の基準で再測定した3回は9.643、8.464、8.302 msだった。Windows isolationは24/24、Hyper-Vは17/17、WSLCは26/26、WSL2 Ubuntu x86-64の起動・回収関連は88/88、OCIは68/68、Kata VMは14/14成功した。Windows・Linuxの全ターゲット・全機能Clippyも成功した。

Windows Dockerでは、作成クライアント終了後に2回不在だったコンテナが約0.74秒後に見つかった。作成結果が不明な間は独立プロセスが共有ロックを保持し、元のデーモンで所有対象の削除を確認する。Windowsホストでは、ローカルNTFSのACLを期限内に復元できないとき、保護した記録を次回起動で読み、同じファイルIDの復元を再試行する。記録を保存できない場合やゲストでは元の所有者が回収を継続する。

Linuxの `namespaced-run` では、通常起動の条件を維持するため、起動失敗後に終了を確認できない場合にだけ回収プロセスを起動し、pin・pidfd・cgroupを引き渡す方式を採用する。終了確認と回収プロセスへの引き渡しがともに永久に失敗する場合、CLIはこれらの資源を保持して再試行を続ける。この条件でのCLI終了期限は未解決とする。

追加レビュー36件の判定と再実行記録は `.local/refactoring/RF09/review-36/review-results.ja.md` にまとめた。Windows Sandboxの必須VM試験は32/32、最終版での製品起動再試験は4/4成功した。Windows isolationは24/24、Hyper-Vは17/17、WSLCは26/26、WSL2 UbuntuのOCIは68/68、Kataは14/14成功した。指摘27は未解決。Windowsのディレクトリ共有では、実行中に作成したファイルにも起動ごとのアクセス許可が継承される。許可中にファイルが同一ボリュームの共有外へ移動すると、終了時に移動先のACLからSIDが消えたことを確認できない。既存の共有動作を維持し、この条件はACL復元の検証済み範囲に含めない。

直近の検証ではWindows isolation 24/24、Hyper-V 17/17、WSLC 26/26、WSL2 UbuntuのOCI統合68/68、Kata VM 14/14が成功した。過去のレビュー40件・66件と直近の27件の判定・実行記録は、それぞれ `.local/refactoring/RF09/review-followup-40/review-results.ja.md`、`.local/refactoring/RF09/review-66/review-results.ja.md`、`.local/refactoring/RF09/review-next-24/review-results.ja.md` にある。

- Windows Sandbox（Store版0.8.114.0、通常ユーザー）の必須VM試験は32/32成功した。以前失敗した製品起動4件もすべて成功し、正常起動・再起動、異常終了・外部停止、監査ログ欠落、MCP v2通信とレポート欠落を検証した。試験後の所有VMは0件。実行記録は `.local/wsb-validation/20261201-094220-4b3333431280449c83629006220fd64f/`。
  - ホストではWindowsのパッケージ登録で署名と配置を確認し、実行ファイルとパッケージディレクトリを固定する。ゲストではホストIPから中継用TCPポートへの受信を許可する。製品試験の新規VM 3回で、最終版のRPCのp95は10.691、8.633、8.451ミリ秒だった。別の並行実行では58.054ミリ秒で20ミリ秒未満の基準を超え、製品の計測を他の実機試験と分けて再測定した。実機の中継試験でも製品版リレーのCOMルール登録とホストのハンドシェイクを確認した。
  - 監査ログ欠落試験は、実際のVM停止後、試験用アダプターが監査ファイルを移動してから停止コマンドをホストに返す。ゲスト終了コード0、ホスト終了コード1、診断 `required guest audit file is missing`、VM回収完了を同じ起動IDで確認した。
- Windows x86-64 でAppContainer／Jobに関する単体試験46件と必須ゲート付き `windows_isolation_e2e` 23件が成功した。ACLの対象ハンドル、複数grantの復元、wait中に残った参照があってもACL・profileを回収する経路を確認した。discoveryの単体試験30件では、4097件の通常ファイルを持つディレクトリ、既存ファイルの読み取り、起動後に追加した `.env` の読み取り拒否（OSエラー5）を確認した。実際のCPythonを起動する必須ゲート付き `protocol_versions` は14/14、専用CPython fixtureを使う `environment_e2e` は16/16、`policy_check_e2e` は43/43成功した。
- Windowsで必須ゲート付き結合テスト17ターゲットを再実行し、327件が成功した（`audit_reopen_e2e` はWindows非対象のため0件）。WindowsのT-BASEでは `cargo fmt`、workspaceとfuzz packageのClippy（警告をエラー扱い）、rustdoc（警告をエラー扱い）、`module_layering`・`docs_check`・`capability_matrix`・`manifest_fixtures` の計52件が成功した。必須ゲートを有効にした `--lib --bins --features fuzzing` は前回の追加レビュー（24件）修正後に2645件成功した（Windowsの一時領域をDドライブに設定）。WSLでもworkspaceとfuzz packageのClippyが成功した。最終版ではWindows・WSLの双方でベンチとfuzzを含む `cargo clippy --locked --workspace --all-targets -- -D warnings` も成功した。
- WSL2 Ubuntu x86-64 で関連単体試験18件が成功した。一般ユーザーと書込可能なcgroup v2を持つrootの双方で、必須ゲート付きの正常起動・proxy喪失時の強制終了が各2件成功した。通常の `run` と `namespaced-run` の双方で、直接の子・中継プロセス・namespace PID 1が同じ専用cgroupに所属し、終了後に削除されたことを確認した。子孫回収中に呼出側の待機を取り消しても同じ回収処理を待ち直せること、その間は親PIDを再利用させず終了コード23を維持することを回帰試験に追加した。最終版で子プロセス管理9件・待機2件、書込可能なcgroup v2での起動・proxy喪失試験2件が成功した。Linux機構別試験の外部IPv6疎通は、このホストにグローバルIPv6アドレスがなく未検証。
- Apple container の模擬CLI試験はWindows・WSLで各20件成功した。短時間での終了コード0／7とstdout、作成から起動までのキャンセル回収を含む。共通OCI試験はWindows 15件、WSL 19件が成功した。macOS向けの全テストはクロスコンパイルの型検査を通過した。macOSのsnapshot削除とApple VMでの実行は未検証。
- Windowsの `windows_probe_e2e` は22/22成功。WSLC 3.0.5.0ではcgroupfsが読み取り専用で、新しいPID名前空間も作成できず、当初の前提検査とguest起動は失敗した。修正後の `product::wslc_product_run_image` は必須ゲート下で成功した。MCPの初期化、ツール一覧取得、ファイル読み取り、終了コード0を確認し、guest reportの `process_lifetime` に専用PID名前空間が `verified` として記録された。ホスト側は停止済みのものを含むWSLCの一覧でコンテナの削除を確認した。
- 前回の追加レビュー（24件）後のWSLC実機検証は `MCP_WRIT_REQUIRE_WSLC_TESTS=1` で26/26成功（WSLC試験17件・共通KDL試験9件、180.82秒）。停止済みコンテナを完全IDと名前でそれぞれ検索でき、削除後は両方の検索結果が空になることを確認した。外部SIGINTで同じ起動IDのコンテナを停止して回収する試験も成功した。子の自然終了時に最後の応答と監査記録を書き終える回帰試験を含む `mcp_wire_e2e` はWindows・WSLで各66/66成功した。
- Linux用PATHとLinuxファイルシステム上のfixtureを使ったWSLの必須ゲート試験は、`workload_hash_e2e` 15、`plan_report_e2e` 37、`integration` 21、`protocol_versions` 15、`mcp_wire_e2e` 65、`tool_enforcement_e2e` 41、`environment_e2e` 16の計210件が成功した。WindowsのGo fixtureは3件、直接・sandbox経由でMCP 2 revisionを試した4ケースも成功した。
- 修正後のmacOS・Apple VMの実機結果は未確認。Linux AArch64は下記のRound 2に記す。Hyper-V検証スクリプトの空き40 GiB要件はCargo出力先とTEMPのドライブに適用される。今回は両方をDドライブに置いた。auditor開始失敗とstdio取得失敗の故障注入はRF-T06に残す。
- 検証後、Windows Dockerのプロジェクト中間イメージ9件と未起動のビルドコンテナ1件、Ubuntu Dockerのイメージ17件（今回取得したベース4件を含む）とビルドキャッシュ311件、WSLCの試験用イメージ15件を削除した。Docker DesktopのLinuxエンジンは0件。元のWindowsエンジンへの復帰と、既存の共有Windows Server Core 1件・WSLCのUbuntu 3件の保持を確認した。追加レビュー後の再検証で作成したWSLCイメージ3件も削除した。
- Linuxでは、ピン付きの非サンドボックス起動をホストで拒否し、読み取り専用cgroupを使うguest PID 1では検証済みの実行ファイルを起動できた。子孫の終了を証明できないUnix経路では、親終了時点でパイプに残った応答を読み切り、子孫が書込端を保持していても終了できることを実パイプで確認した。
- discoveryで新規に付与する権限数を全ルートの合計で制限した（全OSで32,768件。Windows以外は当初8,192件で、12月2日のRound 2で統一した）。Windowsの実CPythonを使うハッシュ検証は通常のfixtureで成功し、同じfixtureに32,769ファイルを追加すると、権限数超過を報告して起動前に終了コード1を返した。
- Hyper-V実機で、許可プロセスの接続とacceptに成功した同じゲスト内のTCP宛先に対し、AppContainer内の親・子はともにOSエラー10013となった。起動ID・ポート・許可時の結果を同じ試験の記録に保存した（RF-T02）。

**Round 2の検証（2026-12-02）**

対象は `50ff4e8` と未コミットの作業ツリー。記録は `.local/refactoring/RF09/round2-20261202/round2-results.ja.md` にある。

- マージ済み `50f0389` のCIは、Linux tests（x86-64、AArch64実機）、CI、Container tests、Go MCP runtime compatibilityが成功し、Platform tests（macOS・Windows）とMCP server verification（3 OS）が失敗した。
  - Linux・macOSの実サーバー試験6件は、標準的なNode・CPythonの導入先がdiscoveryの権限数上限（8,192件）を超えたことが原因だった。上限を全OSで32,768件に統一した。WSLにCIと同じ導入先を作り、修正前は11成功／6失敗、修正後は16成功／1失敗を確認した。残る `filesystem_stages` stage3は親版 `7e258dd` でも失敗する。
  - Windows単体のJob回収試験2件は、昇格環境で `SeDebugPrivilege` が有効なために失敗した。Hyper-V分離コンテナとWindows Sandboxのゲストで再現した。試験を子プロセスへ隔離して特権を外す修正後は、Windows Sandboxの同じ条件で2件とも成功した。
  - macOS単体1件は試験の期待値を修正した（macOSでは未実行）。Windows単体 `discovery_starts_protected_windows_powershell` と実サーバー `git_stages` stage5の原因は未特定で、CIの再実行が必要。
- 段階表の代表ケースを親版と比較した。Windows x86-64の17ケースは終了コードと残存物がすべて一致した。Linux x86-64の25ケースは、意図して拒否に変えたピン付きdry-runのホスト起動（終了コード0 → 1）を除いて一致した。
  - 新版では、起動直後に出力するワークロードの `mcp_message.*` が `session.started` より前に記録されることがあった（Linuxで20回中5回）。Auditorリレーの起動を `session.started`・`server.connected` の記録後へ移し、回帰試験を追加した。修正後はLinuxの3ケース各20回、Windowsの3ケース各10回とも0回だった。
  - 新版のLinuxでは、リーダーに生きた子孫があるセッションを止めると、回収確認の警告 `captured descendant identity remains present or unreadable after the teardown sweep` が出た（サンドボックス付きセッションのSIGINT停止で10回中9回、旧版は0回、残存プロセスはどちらも0）。SIGKILL後の子孫は、ガードが回収するまでゾンビとして `/proc` に残り、回収確認はこれを生存と判定していた。Linuxでは、スレッドが残っていないゾンビを終了済みと判定するように修正し、単体3件と結合1件の回帰試験を追加した。修正後は、SIGINT停止の4ケース各20回（無負荷とCPU負荷下）と段階表の同じケース10回とも0回だった。macOSの判定は変えていない。
  - 新版では、ワークロードが自分で終了したセッションの `server.disconnected` の `reason` が、常に `auditor_closed` になっていた。旧版の値は実行ごとに変わり、多くは `child_exited` だった（Linuxで、クライアントの切断後に終了するワークロードは20回中17〜18回、4秒後に終了するdry-runのワークロードは10回中5回）。新版の自然終了待ちは、リーダーの終了を確認した後、子孫の回収を終えてから戻る。その前に、パイプが閉じてリレーが終わっていた。自然終了待ちがリーダーの終了を確認した時点で印を付け、待機中に終わったリレーは、リーダーが終了済みならワークロードの終了として扱うように修正した。待機の開始前に終わっていたリレーは、従来どおり `auditor_closed` とする。単体6件（うち3件はUnixのみ）と結合1件の回帰試験を追加した。修正後のLinux x86-64では、旧版が `child_exited` を記録した13ケースの計220回がすべて `child_exited` で、すぐ終了する3ケースは旧新とも `auditor_closed` だった。Windowsは8ケース各10回で旧版と一致した。macOSとLinux AArch64では実行していない。
  - 新版のLinuxでは、dry-runで子孫がstdoutを持ったままリーダーが終了すると、旧版より終了が遅かった（`mcp-writ run` 全体の中央値で、0.3秒後に終了する場合は385 → 409〜432 ms、1.2秒後に終了する場合は1281 → 1415 ms）。新版はリーダーの終了を定期確認（間隔は最大250 ms）で検出し、子孫がパイプを持っている間は、確認を早めるものがなかった。Linuxでは、リーダーのpidfdが終了を知らせた時点で確認するように修正した。終了の判定は従来の確認のままで、pidfdを使えない環境では定期確認だけになる。単体試験2件を追加した（1件はUnix共通、1件はLinuxのみ）。修正後のLinux x86-64は旧版と同じ速さになった（同じ2ケースの中央値は、旧版390・1289 ms、修正前432・1440 ms、修正後386・1291 ms）。サンドボックス付きのセッションと、子孫を残さない終了には、もともと差がない。macOSなど、Linux以外のUnixの自然終了待ちには、SIGCHLDの通知で確認する処理を入れた。tokioがそれらのOSで子プロセスの起動時に登録するハンドラの通知を受けるだけで、新しいシグナルハンドラは増えない。この処理はmacOSで実行していない。WSLでのクロスClippyで型検査だけを行った。macOSに同じ遅れがあったかどうかも計測していない。
  - ホストやWSLに負荷がある状態では、`reason` の修正後も、自分で終了したワークロードが `auditor_closed` と記録されることがあった（4つの計測の合計で、pidfdの修正前は1,110回中7回、修正後は1,110回中8回。旧版は360回中32回）。旧版にもある競合で、回数は旧版より少ない。pidfdの修正の前後で差は見られない。これ以上減らすかは未決。
  - hostの `mcp-writ run` はSIGTERMを処理せず、`mcp-secure-runner` はhostでもnamespaceのPID 1でも子へ転送する。この差は旧新で同じだった。
- Windows x86-64のRound 2当時の最終ツリーでは、`cargo fmt`、Clippy、rustdoc、doctestが成功した。単体は2705件成功／1件失敗（この機械のAppData ACLに起因する既知の失敗）、構造試験は52件、結合27ターゲットは533件が成功した。Windows isolationは24/24、WSLCは26/26、Hyper-Vは17/17、Windows Sandboxの必須VM試験は32/32成功した（製品起動3回のRPCのp95は11.868、9.208、11.936 ms）。
  - Hyper-Vの最初の実行は、離脱を許さないWindows Jobの中から起動したため、ホストのディレクトリを保護する2件が起動前に拒否された（仕様どおり）。Jobの外から再実行して17/17となった。
  - ここに挙げた結果は、Linuxの終了検出の修正まで入れたツリーで取り直した。それより前のツリーでの結果は、追加した試験の分（単体3件、結合1件）を除いて同じだった（停止時の警告を修正した後の結合の1回目だけ、`denial_audit_e2e` の1件が試験用のポートを選べずに失敗し、再実行では成功した）。macOS向けの通知を入れた後は、バックエンド4種以外を取り直し、同じ結果だった（このときも結合の1回目に同じ1件が同じ理由で失敗し、その対象だけの再実行では11件とも成功した）。
- WSL2 Ubuntu x86-64のRound 2当時の最終ツリーでは、`cargo fmt`、Clippy、rustdoc、doctest、`linux_mechanism_e2e` 23/23、OCI 68/68、Kata VM 14/14が成功した。単体は2969件成功／3件失敗、結合26ターゲットは566件成功／5件失敗だった。macOS向けの通知を入れた後は、OCIとKata VM以外を取り直し、同じ結果だった。失敗8件はいずれもunotifyの `process_vm_readv` で、親版でも同じ8件が失敗する。このWSLカーネル（6.18.58.1）固有で、原因は未特定。
- Linux AArch64は、QEMUの仮想マシン（Ubuntu 24.04.5、kernel 6.8）で確認した。単体2965件が成功し、結合26ターゲットは569件成功／1件失敗だった。失敗は `unotify_e2e::sigterm_terminates_supervised_child` で、エミュレーション下ではSIGTERMハンドラの設置（0.83〜0.89秒）が試験の固定待ち800 msを超える。設置後のSIGTERMは10回とも終了コード143だった。実機の結果ではない。この結果は `reason` と終了検出の修正を入れる前のツリーのもので、修正後のツリーはLinux AArch64で実行していない（macOS上の仮想マシンで確認する）。
- `aarch64-apple-darwin`・`x86_64-apple-darwin`・`aarch64-unknown-linux-gnu` のクロスClippyは成功した。macOS nativeとApple container VMは未実行。M5の性能比較は再計測していない。
- RF09で追加したdiscovery用プロセスのイメージ検証は、WindowsコンテナとWindows Sandboxのゲスト内でOSエラー31になる。ホストでは発生しない。扱いは未決。

**macOS nativeとLinux AArch64の検証（2026-12-03）**

対象は当時の最終ツリー `43edfa5` と、macOSの検証で見つかった問題への修正を加えた作業ツリー。ホストはmacOS 26.6.2 arm64（rustc 1.99.0）。

- macOS nativeの当時の最終ツリーで、`cargo fmt`、Clippy、rustdoc、doctestが成功した。修正込みの作業ツリーで単体は2812件成功／0件失敗（bin 1件を含む。`--lib --bins --features fuzzing`）、構造試験（docs_check 14・capability_matrix 17・manifest_fixtures 16・module_layering）も成功した。
- Round 2でmacOSに入れた修正のキー試験を `MCP_WRIT_REQUIRE_E2E_TESTS=1` で個別に実行し、SIGCHLDの通知でリーダーの終了を検出する `leader_exit_is_noticed_before_the_poll_interval_ends`、`natural_exit_is_published_before_descendants_release_stdout`、`requested_probe_cuts_the_poll_interval_short`、`leader_exit_probe_follows_the_unreaped_leader` の4件が成功した（macOS実機で初めての実行）。さらに、initialize応答後に自分で終了するワークロードの監査を実機で確認し、`server.disconnected` の `reason` が4回とも `child_exited` と記録された。
- 結合27ターゲットを `MCP_WRIT_REQUIRE_E2E_TESTS=1` で実行し、564件成功／1件失敗。失敗は `macos_proxy_e2e::proxy_allowed_connect_relays_and_audits` で、全ターゲット並行実行の負荷下でエコー応答の転送が間に合わなかった（`PING-BACK` が空）。単独3回とターゲット全体2回の再実行はすべて成功した。`denial_audit_e2e` のポート選択と同じく負荷依存の揺らぎとして記録する。
- 検証で見つかった2件の問題を修正した。いずれもRound 2の回帰ではなく、macOS実機で初めて表面化した既存の問題である。
  - mcp_wire_e2eの2試験（`final_response` 系）が使うaudit logパスは、`tempfile` が返す生のスペリング（`/var/folders/...`）で、macOSのシステム標準シンボリックリンク（`/var` → `/private/var`）を経由していた。audit sinkの `O_NOFOLLOW` 祖先walk（`7aa068a` の堅牢化）はリンクを含む祖先鎖を拒否するため、guardが `Not a directory (os error 20)` で起動に失敗していた。成功している他の65試験と同じ正規化済みの監査パス（`common::next_audit_log_path()`）を使うように試験を修正した。
  - tools/list discoveryのsecret carveは、コマンドツリーの全ファイルにexact-file grantを発行する。Homebrew python3.14（約4,400ファイル）ではSBPLプロファイルが約940KBに達し、macOSのseatbeltコンパイラの実効天井を超えていた。実測では、プロファイルが約720-740KBを超えると `sandbox-exec` はエラーを返さず子を起動せず無応答のまま残り、initializeがタイムアウトした（`/bin/echo` すら起動しないことを確認）。スキャンでシークレットが見つからなかった部分ツリーを再帰grantへcollapseする適応的な仕組みを入れた。件数予算と推定SBPLサイズの両方が上限内のツリーは全OSで従来どおりexact-fileを維持する。macOSでは、件数予算（2048件）を超えた場合は件数を下げるcollapseを、件数が予算内でも推定SBPLサイズが640 KiBを超えた場合は推定サイズを実際に下げるcollapseを、独立した2つの圧力として順に適用する。どちらの閾値超過も部分ツリーを自動的にcollapse対象にするのではない。候補は、シークレット・未スキャン要素・denyと交差しないscanned directoryに限られる。件数パスでは正のnet count savingsがあるものだけを大きい順に採用し、SBPLパスでは件数上限を超えない範囲でadditive lower boundまたはwhole-plan再見積りが正のbyte savingsを示すものだけを採用する。macOSではさらに、`require_unreplaceable_ancestry` が拒否する祖先を持つ候補を両方のパスで外す。したがって、grant件数だけが予算内でもexact-fileの意味論は保証されない。シークレットを含むディレクトリとその祖先はcollapseせず兄弟ファイルはexactのままとする。最終パス（`deny_covered_secrets`）はgrantにカバーされるシークレットをexactなパスとして `fs.denied_paths` に追加する。denyの追加自体は起動の拒否ではない。パスを正確に表現できる構成ではこのカバレッジは成功し、backend側の起動拒否はdenyを正確に表現できない場合に別途発生する（Landlockはparent再帰grantの内側のsubpath denyを表現できず、準備段階で拒否する）。Linux・Windowsの予算は従来の32,768件のままで、従来受理できたツリーのexactnessは変わらず、collapseは従来拒否されていた超大きいツリーにだけ有効になる。修正後のpython3.14のプロファイルは401行・43.6KB（修正前は4593行・約940KB）で、discoveryはtools/listの取得に成功した。`protocol_versions` 15/15、`policy_check_e2e` 43/43、`mcp_wire_e2e` 67/67が成功した。collapseでexact-fileの意味論から外れるのは、スキャン後にツリーへ追加される通常ファイルである。recursive ruleは通常ファイルとdirectory vnodeだけを対象にし、symlink vnode自体はカバーしない。ツリー内symlinkの解決が許可される場合でも、それはcollapseによる追加アクセスではなく、spelled chainの個々のhopに対してemitされるliteral ruleによるものである。いずれの場合もサンドボックス内のサーバーは書き込みできないが、外部プロセスによる追加・変更までsandboxが保証するわけではない。このtrusted-writer条件はbackendが強制する検査ではなく、pathnameベースのSBPL grantが検査済みオブジェクトから差し替えられないようにするための運用前提である（`MCP_WRIT_ALLOW_REPLACEABLE_PATHS` または個別exemptionで明示的に緩和できる）。LinuxとWindowsではobject identityとhandle/fdに結び付いたgrantが入れ替わりを検出するため、実装のancestry predicateは常にfalseを返し、この追加前提は課さない。
- 検証後にさらに1件修正した。macOSで `/tmp/x` や `/var/...` のスペリングのaudit logパスは、プラットフォーム標準のシンボリックリンクを含むため製品が拒否していた（`/private/tmp` など正規スペリングや相対パスは動作する）。`$TMPDIR` が `/var/folders/...` であるmacOSではユーザーが普通に指定するパスで拒否になりうる。`require_trusted_source_file` と同じ契約に揃え、スペリングの親鎖を正規化してから、スペリング側と解決側の両方の祖先が書込み制限されていることを証明し、解決後の鎖を従来の `O_NOFOLLOW` walkでピンするようにした。leafのシンボリックリンク拒否は変わらない。`/tmp` 経由のスペリングで監査が書かれることを実機で確認し、sink単体93件と audit_durability・audit_reopen・mcp_wire の結合も成功した。なお残る既存の問題として、SBPLのbase profileに `(allow file-read* (subpath "/usr/**"))` などリテラル `**` を含む行があり、subpathの `**` はパス要素としてマッチしないためdead ruleと思われる（既存。他のbase grantが実パスをカバーしており実害はない）。
- Linux AArch64は、当時の最終ツリー `43edfa5` のブランチへlinux-tests.yml workflowをdispatchし、実機のubuntu-24.04-arm runnerで確認した（run 47056638034。QEMUエミュレーションではなくプロジェクトの正式な実機経路）。単体2972件を含む全ステップで failed=0、合計3544件が成功した。x86-64 legも成功した（初回は `v3_policy_self_test_still_spawns` がcgroup v2のdelegate環境依存で1件失敗し、再実行で成功。runner環境の変動で、11月30日のscheduled runでもarm runnerがdelegationできない日があった）。
- Apple container VMは、`scripts/validate-apple-container.sh` を当時の最終ツリー `43edfa5` で実行し、結果 `vm-tests-passed`、19件成功／0件失敗／0件スキップだった。証拠（metrics 2件・lifecycle 4件・host launch report・audit log）の完整性検査とワークディレクトリの後片付けも成功した（記録: `.local/apple-validation/20261203-135723-29067106e91615d878469cc271965f3d/`、container CLI 1.5.0）。ホストの空きは28〜30 GiBでスクリプトの40 GiBゲートに届かなかったが、実際の消費はビルドとイメージで数GiBと見込まれたため、床を `MCP_WRIT_MIN_FREE_KB` で調整可能にしたうえで 8 GiB に下げて実行した（cargo cleanは発動せず、デフォルト40 GiBは変わらない）。

**`f9e82f1` のmacOS検証（2026-12-04）**

検証実行時は `f9e82f1` のクリーンな作業ツリー、macOS 26.6.2 arm64、rustc 1.99.0。記録は `.local/rf09-macos-f9e82f1/`。

- `cargo fmt`、workspace・fuzz packageのClippy、rustdoc、doctestが成功した。`cargo test --locked --lib --bins --features fuzzing` はlib 2,829件＋bin 1件成功、0件失敗だった。
- platform-tests相当の27 targetを `MCP_WRIT_REQUIRE_E2E_TESTS=1` で実行し、終了コード0だった。テスト登録のある26 targetで565件成功／0件失敗／0件ignored。`unotify_e2e` はmacOSでは登録0件であり、成功件数に含めない。
- Apple container VMは `scripts/validate-apple-container.sh` で `vm-tests-passed`、19件成功／0件失敗／0件スキップだった。証拠完整性検査とワークディレクトリの後片付けも成功した（記録: `.local/apple-validation/20261204-054147-fa1b838c4220ecd72b2d1b2f6d2d64fa/`、container CLI 1.5.0）。この経路はLinux guestのLandlock・reapを通るが、native Linux host検証の代用ではない。
- これらで、Windows側で記録済みのWindows backend・WSL2 Ubuntu x86-64の証拠と、macOS側のmacOS native・Apple container VM・Linux AArch64の証拠が揃った。本節はbackend matrixのmacOS側完了記録であり、Windows未実施を理由にmatrixを未完へ戻すものではない。macOS単独の親版A/B比較は行っていないが、代表比較はWindows x86-64とLinux x86-64で完了している。

**検証・計測:** T-BASE、T-LAUNCH、T-REPORT、T-AUDIT、T-PROTOCOL。native Linux x86-64／AArch64、Windows、macOSと変更対象backend、Go fixtureの互換性を確認する。M5で準備・初回応答・停止・残存リソースを比較する。

- Windows x86-64とWSL2 Ubuntu x86-64で、RF09の親版 `7e258dd` と追加レビュー修正前の版を同じ `--release --locked` 条件で比較した。spawn前の準備、MCP初回応答、停止、ピークメモリ、残存資源を記録した。guest runnerは直接起動し、runnerのプロセス開始から終了までを計測した。元データと集計は `.local/refactoring/RF09/m5-20261201/` に保存した。
  - Windowsでは旧新版の比較（A/B）1,312回、親版同士の比較（A/A）2,592回。pin付きnative hostの準備は20.46 → 20.57 ms、初回応答は49.62 → 51.87 ms、停止は38.90 → 39.26 msだった。値は各版8回の平均を1組とした10組の中央値。
  - WSLでは子孫回収の通知を待つ修正後、host・guestの6ケースでA/B 984回、A/A 1,944回。pin付きLandlock hostの準備は12.87 → 12.76 ms、初回応答は29.94 → 30.49 ms、停止は20.11 → 20.45 ms。pin付きguestの停止は14.76 → 14.96 msで、修正前に観測した8〜18 msの停止遅延は再現しなかった。
  - 監督付き起動はA/Aを含めてWindows 2,440回、WSL 2,928回。観測対象の残存プロセス・一時ファイル、WindowsのAppContainer profileと検査対象ACLに残ったSID、Linuxの専用cgroup、監査イベントの欠落はいずれも0件だった。
  - 全指標の性能非後退の判定は保留。旧新版の対応する組の比の中央値はWindowsの26指標・WSLの24指標すべてで調査開始帯域内だった。CPUを固定し反復数を増やしても、親版同士の揺れが10%を超えた指標がWindowsで11件（最大33.9%）、WSLで14件（最大30.0%）残った。

**完了条件:** 呼出側の前提と重複した失敗処理が減り、各資源の所有者と回収経路が説明できる。全変更経路の機能・セキュリティを維持し、性能が後退しない。速度向上自体は採用条件にしない。失敗段階表の各行は、本PRの検証範囲で自然に誘発できるものを実行して結果を記録する。auditor relay起動失敗とstdio取得失敗は安全に誘発する手段がないため「未検証（レビュー確認のみ）」と明記し、検証済み件数には数えない——この2件の実行検証はRF-T06の完了条件に引き継ぐ。

**移行・戻し方:** 抽出・所有権移管の順に独立コミットとし、依存順の逆順で戻す。稼働sessionの途中で所有者を差し替えず、停止・drain・子孫回収後に切り替える。RF01〜RF03およびRF-T02の修正は保持する。

<a id="rf10"></a>

### RF10 小規模な追加改善

直接依存: 各対象のRF00基準。RF10-INSPECTの解析変更はRF-T03のケース移行より先に実施し、移行は変更済みコードで完了条件を確認する。優先度: D。以下は対象ごとに別PRで扱い、実測効果が不明確なら採用しない。

**RF10-CLI: 同期コマンドのruntime構築回避**

主な変更先: [main.rs](../src/main.rs)、[cli/mod.rs](../src/cli/mod.rs)、同期commandの入口。現在の`real_main`は`#[tokio::main]`で、引数解析と同期dispatchもruntime構築後に行う。

- [x] help／version／inspect／capability matrixと引数エラーのstdout・stderr・終了コードを固定する。同期とasyncのcommandを現行呼出先で分類する。 → 9ケース(version/help/capability-matrix/inspect human+json/引数エラー4種)のstdout・stderr・終了コードがparent/candidateでbyte一致(`.local/refactoring/RF10/run-20261205-174304/cli-output-compare.json`、all_equal=true、clippy修正後の最終バイナリで再確認)。`policy resolve`もkdl/json両形式でbyte一致を追加確認。同期commandは`Inspect`/`CapabilityMatrix`/`PolicyResolve`/`Info`と分類
- [x] 引数解析と同期dispatchをruntime構築前へ移し、asyncが必要な経路でだけruntimeを構築する。Linux内部`namespaced-init`／`namespaced-probe`の最優先dispatchは現在どおりworker生成前に保つ。 → `main.rs`で`cli::parse_args`後に同期4種をruntime構築前の`run_sync`でdispatchし、async経路のみmulti-thread runtimeを遅延構築。helper系の最優先dispatchはparse前ループのまま不変。3ハンドラの到達範囲にtokio依存がないことをgrepとruntime無しでの実実行(policy resolve kdl/json、inspect PE/スクリプト)で確認
- [x] normal run、内部helper、引数エラー、同期コマンドを対で確認し、M5のCLI起動で改善を測る。T-BASE、T-REPORT、影響するCLI／T-LAUNCH試験を実行する。 → M5はABBA交互60ペアでp50比0.9345(A/Aノイズ0.9992、約6.5%改善)。T-BASE(fmt/clippy -D warnings/doc rc=0、lib+bins 2749 pass/0 fail)、T-REPORT 4 target全pass(plan_report_e2e 37、capability_matrix 6、diagnostics 12、policy_check 43)、integration 21/21でasync実spawn経路を確認。Linux helperの単一スレッド要件はmacOS hostでaarch64 musl static binaryをrust-lldでbuildし、Apple containerのlinux/arm64で`namespaced-probe`を実行して確認した。probe自体はApple containerのmasked `/proc`制約で`proc-mount`がEPERMとなったが、同一`unshare`の`userns/netns/mountns/pidns=true`まで到達した。`CLONE_NEWUSER`はmultithreaded callerではEINVALとなるため、Tokio worker生成前dispatchがnative Linux実行でも確認できた(`.local/refactoring/RF10/run-20261205-221317-macos/linux-helper-verify.log`、`namespaced-probe.out`)

完了条件・戻し方: 外部出力とLinux helperの単一スレッド要件が一致し、対象CLIの起動が改善する。dispatch変更だけを戻せる単位にする。

**RF10-FRAME: 所有bufferの再利用**

主な変更先: [framing.rs](../src/framing.rs)の`read_frame_bounded`・`read_line_bounded`と直接呼出側。

- [x] frame読込後のbytes→String変換とallocationを観測し、正常UTF-8で所有bufferを再利用できる地点を特定する。 → M1計測でframeごとに2 allocation(bytes収集用+String複写用)を観測し、valid UTF-8では`String::from_utf8`によるVec所有権移管で複写を除去できると特定
- [x] 正常系を再利用へ変更し、不正UTF-8の従来動作を同じエラー／変換規則で維持する。既定10 MiBと設定上限のbytes判定を文字数判定に変えない。 → `lossy_string_from_owned`を導入。valid UTF-8はallocation再利用(ポインタ・容量一致を単体テストで断言)、不正UTF-8は従来の`from_utf8_lossy`出力と一致することをテストで固定。bytes上限はbyte数判定のまま150/149byteのマルチバイト境界で確認。EOF・newline・CR stripping・oversize drain・fail-fastのsemanticsは不変
- [x] 改行、EOF、Content-Length、空入力、途中終了、上限ちょうど／超過、不正UTF-8をT-PROTOCOLと`framing` fuzzで検証する。M1のframing単独でallocationと時間を比較する。 → T-PROTOCOL(mcp_wire_e2e 67/67でoversized frame系含む、tool_enforcement 41/41、protocol_versions 14/14)とnoprop fuzz 20,000ケース全pass(oversize/fail_fast/unterminated/partial/chunked coverageあり)。M1 framing単独でalloc events/bytesが厳密に半減・wall約半減(ascii-1m: 821.6µs/2 alloc/2 MiB→321.5µs/1 alloc/1 MiB等4ケース)、M1 check_request全体はverdict/counter完全一致の上p50 755.9µs→677.1µs

完了条件・戻し方: bytes上限と入力挙動を維持してコピーが減り、大小frameで後退しない。buffer変換の変更だけを戻せる単位にする。

**RF10-INSPECT: ELF解析結果と文字列走査の共有**

主な変更先: [elf_parser.rs](../src/inspector/elf_parser.rs)、[strings.rs](../src/inspector/strings.rs)、[text_section.rs](../src/inspector/text_section.rs)、[inspector/mod.rs](../src/inspector/mod.rs)、[profile/mod.rs](../src/inspector/profile/mod.rs)と解析の呼出側。ELF解析はsymbolとstring抽出等の入口に分散し、`Elf::parse`の呼出しは`elf_parser.rs`・`strings.rs`・`profile/mod.rs`にある。

- [x] 解析入口からELF parse回数と中間の文字列配列保持量を測る。 → `inspect.elf.parse.calls`カウンタで3回→1回/iteration(50 iterationsで150→50)を確認し、中間のraw文字列配列保持は逐次化で除去した。当初この項目に含まれた「RF-T03後のT-INSPECTで72ケースの移行とfixture配置が保持されていることを確認する」は、前提のRF-T03が後続PRとなるため実行可能なRF-T03のタスクへ移動した
- [x] ELF parse結果共有を先に実装する。bytesの寿命と各viewの借用を合わせ、Mach-OやUnsupportedの判定へELF前提を漏らさない。 → `profile::analyze`が1回だけ`Elf::parse`し`&Elf`をsymbol抽出・文字列抽出・syscall解決で共有(3→1)。`resolve_syscalls_from_elf`はparsed ELFを受け取るsignatureへ変更し、standaloneの`parse_elf`/`extract_strings`は従来どおり単独parseする形で維持。Mach-O/Unsupported経路にELF前提は漏らさず
- [x] 次の独立コミットで文字列の抽出・分類を逐次化する。出力順、重複排除、URLとpathの分類優先順位、文字列／件数上限、切詰め時のPartial、UTF-8境界を維持する。 → ELF/Mach-O共通の`scan_strings_from_bytes`単一走査と`StringClassifier`逐次分類を導入し中間のraw配列保持を除去。公開関数(`extract_strings`/`classify_strings`/`extract_strings_from_bytes`)はbatch wrapperとしてsignature維持。parse共有と逐次分類は別々に戻せる構造だが、実ブランチでは`1767477`がCLI/framing/inspectorを束ねており、当初想定した独立コミット分割とはずれている。push済み履歴のrewriteは行わず、commit単位の分割が必要なら別branchへのcherry-pick等の非破壊的な方法で別途判断する
- [x] T-BASE、T-INSPECTとM6でELF／Mach-O、x86-64／AArch64、通常・文字列密集・syscall密集・打切り入力を比較する。大入力はメモリに合わせ段階的に増やす。 → macOS側T-INSPECT現行72/72 pass(arm64_p4 13、arm64_p5 24、macho_p6 35)。macOS M6ではsmall ELF x86_64/aarch64・新規Mach-O objectに加え、生成したELF x86_64/AArch64・Mach-O AArch64の文字列密集1/4/16 MiB、130k文字列による打切り、syscall密集1k/8k/32kを比較。24/24比較でoutput sha256とsyscall/URL/path/env件数が完全一致。文字列密集ではalloc events 68.8%、alloc bytes 19.8%、peak 8.6%(対parent比)、打切り入力ではevents 66.7%、bytes 25.0%、peak 0.03%。syscall密集は結果構築支配のためallocationほぼ不変。wallはsyscall密集でparity、文字列密集は1回目passで最大+8.3%に見えたが、x86_64 16 MiBの反復ではparent自体のp50が676.6/694.4/704.1 msまで揺れ、最終pairはcandidateと一致したためノイズレベルのparityと判定。生JSONは`.local/refactoring/RF10/run-20261205-221317-macos/m6-results/`、集計は`m6-summary.json`/`m6-report.md`。candidateの`inspect.elf.parse.calls`はELFで1回/iteration、Mach-Oで0を確認

完了条件・戻し方: 解析出力とPartial／完全解析の区別が一致し、parse回数・保持量・主指標が改善する。parse共有と逐次分類は別々に戻せるようにする。

**RF10-BUILD: release設定の調整**

主な変更先: [Cargo.toml](../Cargo.toml)と既存の配布build手順。

- [x] 対応targetと現在のrelease profile・symbols条件・archive条件を記録する。配布対象を減らすことを軽量化として数えない。 → 配布CLIは`aarch64-apple-darwin`、`x86_64-unknown-linux-gnu`、`aarch64-unknown-linux-gnu`、`x86_64-pc-windows-msvc`、`aarch64-pc-windows-msvc`の5 target。archiveはCLIに加え、対応archのLinux runnerを同梱し、windows-amd64だけ`+crt-static`のWindows runnerとWSB relayも同梱する。`Cargo.toml`とcargo configに`[profile.release]` overrideはなく、cargo 1.99既定(opt-level=3、codegen-units=16、lto=false、stripなし、debugなし、panic=unwind、incremental=false)。release workflowもstrip/LTOを指定せず、Windows runnerだけ`RUSTFLAGS="-C target-feature=+crt-static"`を使う(`.local/refactoring/RF10/run-20261205-221317-macos/rf10-build-inventory.txt`)
- [x] LTO、codegen units、stripを一因子ずつ比較し、他RFの測定と混ぜない。panic方式や依存削除は別の根拠と検証が必要な変更として分離する。 → 比較計画はLTO単独、codegen-units=1単独、strip=symbols単独の3系統とし、panic方式と依存削除は対象外と確定した。ただし全配布targetで同一条件のbuild・実行がそろわないため計測自体は実施せず、部分的な値で採否を判断しない。macOS hostではWindows配布binaryを実行できず、`x86_64-pc-windows-msvc`のcross linkもWindows SDK import library不在(`kernel32.lib`等)で成立しない。`aarch64-pc-windows-msvc`も未導入(`.local/refactoring/RF10/run-20261205-221317-macos/rf10-build-feasibility.txt`)
- [x] 全配布targetでM7のclean／差分build、binary／archiveサイズ、起動、代表RPCを比較する。必要なT-BASEと既存release検証を行う。 → 前提条件を満たせないことをmacOS側でも確認し、M7比較は実施しないと確定した。macOS arm64ではdarwin-arm64だけnative実行でき、LinuxはApple containerで補えてもWindows amd64/arm64の実行証拠が欠ける。採用にはnative macOS/Linux/Windowsまたは同等のCI計測行列が必要であり、一部targetの値で全targetの効果を主張しない

**RF10-BUILD結果: 不採用(調査完了)。** 実測効果の証拠を作れないため「実測効果が不明確なら採用しない」のルールに従い、release profileは変更しなかった。profile比較とM7の採用検討を再開するには、全配布targetを同じ条件でbuild・実行できるnative macOS/Linux/Windows環境または専用CI計測workflowが必要。

完了条件・戻し方: サイズ・build・実行性能の効果と費用を示せる設定だけ採用する。profile差分を独立して戻せるようにし、測定に使った配布artifactを保持する。

## 3 テスト整理の実装手順

この系列では、テストの件数ではなく、入力・境界条件・失敗検出・OS上の実動作を保証の単位とする。認可、監査永続化、世代競合、数値ID、Unicode、symlink、OS隔離、ACL復元、子孫回収の検査を削減目標から逆算して消さない。対応済みMCP revisionと非対応versionの拒否、単体ロジックとwire／OS経路はそれぞれ維持する。製品コードを変えるRFとテストを移動・削除するRF-Tは別PRとし、共通の完了手順に従う。

<a id="rf-t00"></a>

### RF-T00 棚卸し・保証対応表・テスト時間の基準取得

**目的・依存:** RF00の一部として最初に行う。以降の削除判断とM8の比較に使う一覧を作る。全OSの一覧取得を待たず、必要な環境の基準が揃った作業から進められる。

**現状:** レビュー時のWindows既定featureではlib 2,513件、integration 740件、計3,253件が登録され、`common::kdl::tests`の9ケースが25 targetに入り225登録となっていた。これは`--list`の結果であり、実行成功数ではない。別の範囲で取得した前回レビューの2,681件の成功数とは増減を比較しない。

**調査先:** [Cargo.toml](../Cargo.toml)、[src/testutil.rs](../src/testutil.rs)、[tests/common](../tests/common/mod.rs)、[workflows](../.github/workflows)、[test matrix](test-matrix.md)、各テストの`cfg`と関数内のskip条件。

**タスク**

- [x] 実装開始時のHEAD、dirty diff、Rust／Cargo版、target triple、OS／architecture、features、必須ゲート、runner、fixture依存を記録する。未コミットの変更を含めて計測する場合はその差分も証跡に含める。 → `.local/refactoring/RF-T00/run-20261207-01/inventory.md`と`environment.json`。HEAD `186dc18062e1b650366125aa512a0cfa46999c08`、開始時dirty diffなし、Windows 11 `10.0.26300` x86_64、rustc/cargo 1.99.0、default/`fuzzing`、require gates未設定、fixture依存を記録。追加の`.local/refactoring/RF-T00/run-20261207-02-macos-linux-aarch64/`ではHEAD `23d0fab7f4bb30b5d630d79a44da4d0a8a2b6ec0`、開始時tracked diffなし、macOS 26.6.2 arm64（`aarch64-apple-darwin`、rustc/cargo 1.99.0、Node v24.6.0、Python 3.14.6、Go 1.25.6）とLinux aarch64 Apple Container（Debian 13 trixie、kernel 6.18.35、`aarch64-unknown-linux-gnu`、rustc/cargo 1.99.0、Node v22.23.5、Python 3.13.5、Goなし、8 CPU/12 GiB、CAP_SYS_ADMIN、virtiofs）を`inventory.md`/`environment.json`に記録
- [x] 下記コマンドでtarget一覧と登録名を取得する。既定featureとCIで使う`fuzzing`を区別し、該当OSごとに保存する。`cargo metadata`のtest targetとworkflowの明示的な`--test`列挙を突き合わせる。 → 棚卸し自体は実施済み。Windowsでdefault 3,533件(unit 2,774/integration 759)、`fuzzing` 3,537件、Linux x86_64 containerでdefault 3,844件(unit 3,011/integration 833)、`fuzzing` 3,848件(unit 3,015/integration 833)を保存。run-20261207-02ではmacOSでdefault 3,639件(unit 2,854/integration 785)、`fuzzing` 3,643件(unit 2,858/integration 785)、Linux aarch64 containerでdefault 3,845件(unit 3,012/integration 833)、`fuzzing` 3,849件(unit 3,016/integration 833)を保存。`fuzzing`差分は各OSともfaçade 4件。common KDL重複はWindows 26target×9=234、macOS 27target×9=243、Linux x86_64/aarch64とも29target×9=261。`denial_classification`は10登録中9件がRF-T01で削除/移動予定のcommon KDL重複で、workflow明示列挙にもtest matrixにもownerが無い。Actions利用枠が無いためCIへのowner追加は行わず、CI未実行を意図的状態とし、owner登録の最終判断はRF-T01の移行作業へ帰属させる決定を`denial-classification-owner-review.md`に記録した。target別は`target-inventory.md`、`linux-container/linux-target-inventory.md`、run-20261207-02の`macos/target-inventory/target-inventory.md`と`linux-aarch64-container/target-inventory/target-inventory.md`。run-20261207-02でもworkflow明示targetのmetadata欠落はなく、metadata側の未明示targetは`apple_container_vm_e2e`、`denial_classification`、`ebpf_e2e`、`hyperv_vm_e2e`、`kata_vm_e2e`、`windows_isolation_e2e`、`wslc_container_e2e`
- [x] 削除・移動候補について、入力、事前条件、assertion、失敗する経路を読んで保証対応表を埋める。名前が似ているだけのケースを重複としない。`cfg`、関数内の早期return、`ignored`、必要な権限・サービスも記録する。 → `guarantee-map.md`にInspector 72件、common KDL 9件、trajectory/no-op重複、schema修正済み保証、self-test固有入力、fixture builderを記録。`deny_tool_probe_does_not_need_a_child`はchecker label/detail差のため保留
- [x] 必要な環境で影響targetを実行し、登録数、実行数、pass、fail、skip、0件、タイムアウトを分ける。関数内returnはRustのharness上でpassとなり得るため、`SKIP:`等の診断とコード読解で未実行を区別する。 → Windows localとLinux x86_64 Docker containerで影響selectorを実行し`raw/warm-*.summary.json`と`linux-container/raw/*.summary.json`へ分類。WindowsではInspector 72/72、KDL重複234/234、self_test/integration 5/5、lib self_test 22/22等がpass。Linux x86_64 privileged containerではKDL重複261/261、denial_classification 10/10、RF-T01 target群106/106、Inspector 72/72、self_test integration 6/6、lib self_test 22/22、go_runtime_policy 7/7、Linux専用go runtime filter 1/1がpass。open_path fixtureはLinux combinedで4件、該当singleで各1件 compile。Node v22.23.5補正後の`workload_hash_e2e`は16/16 pass・skip診断0。chmod-000経路はuid1000 runで`diagnostics_e2e` 14/14 pass・skip診断0。run-20261207-02のmacOSではKDL重複243/243、denial_classification 10/10、RF-T01 target群106/106、Inspector 72/72、self_test integration 5/5、lib self_test 22/22、go_runtime_policy 7/7、open_path combined 47/47がpassでskip診断0。Linux aarch64ではKDL重複261/261、denial_classification 10/10、RF-T01 target群106/106、Inspector 72/72、self_test integration 6/6、lib self_test 22/22、go_runtime_policy 7/7、Linux専用go runtime filter 1/1、open_path combined 49/49がpass。Linuxの`apply_sandbox` selectorは`cfg(non_linux)`側が存在しないため1/1、macOSでは2/2。Linux aarch64のroot runではchmod-000経路について`SKIP: root bypasses the 0o000 mode`診断1件が出たが、補足uid1000 runで`diagnostics_e2e` 14/14 pass・skip診断0を確認。Node v22.23.5のLinux aarch64 `workload_hash_e2e`は16/16 pass・skip診断0。Landlock/cgroup/namespace由来のskip、Go不在由来の失敗、timeout、0件の影響selectorは無かった。Windows 0件のLinux専用filterは誤呼出しの証拠として保持し成功数へ加えない。`policy_check_e2e::check_tools_list_match_and_mismatch`はWindowsで`server closed stdout without responding`の未解決baseline failure
- [x] M8に従い、空の専用`CARGO_TARGET_DIR`でのtest compile／link、一度ビルドした後の実行、実行中のfixtureコンパイル、CI実行時間を分けて取得する。測定用ディレクトリを他作業と共有しない。clean比較のために既存のユーザー用`target`を削除しない。 → clean compile default 94.926s、`fuzzing` 94.405s。default第1回はrustc ICE/STATUS_STACK_BUFFER_OVERRUNでrc=101となり、logをpreserveして空dirで再測定。warm selector別wall時間、open_path fixture rustc dirs(combined 3、各consumer単独1)、GitHub Actions直近runのqueue/execution/job合計を`inventory.md`と`ci-baseline.json`に記録。Linux x86_64 containerではclean compile default 98.541s、`fuzzing` 107.202s、list 0.734s/0.827s、open_path fixture compile combined 4件を`linux-container/linux-container-baseline.md`に記録。run-20261207-02のmacOSではclean compile default 57.276s、`fuzzing` 56.144s、list 20.286s/19.922s、open_path fixture dirsはcombined 3、diagnostics/path-resolution/workload-hash各1、self_test 0。Linux aarch64 Apple Containerではclean compile default 336.607s、`fuzzing` 599.400s、list 2.431s/8.257s、open_path fixtureはLinux x86_64と同じTMPDIR直下entry基準で、build dirs／TMPDIR直下fixture files／rustc invocation数はcombined 3/1/4、diagnostics/path-resolution/workload-hash各1/0/1、self_test単独0/1/1、self_test integration 0/1/1（`mcp_writ_open_path_server_14111`）。build dir内の`open_path_server`出力はdir側の1 invocationに含めて二重計上しない。Linux aarch64のaccepted runは8 CPU/12 GiB・virtiofs環境で、1 GiB停滞と6 GiB SIGKILLの未遂は不採用証跡として保存。専用target dirを使用し既存`target`は削除せず、測定後のtarget dirは`cargo clean`で除去。CIはActions利用枠不足のため新規実行なし。peak memoryはmacOS/Linux aarch64とも未測定で、wallとchild-process CPU deltaを記録
- [x] `.local/refactoring/RF-T00/<run>/`等に生ログと対応表を保存し、PRの証跡artifactへ必要な記録を添付して、レビューアーが参照できることを確認する。記録に存在しないOSの結果を補完して書かない。 → 生ログと対応表は`.local/refactoring/RF-T00/run-20261207-01/`（Windows hostとLinux x86_64 container）とrun-20261207-02（macOS hostとLinux aarch64 container、macOS machineで測定）に保存した。reviewer参照用の証跡artifactは`docs/validation/rf-t00-run-20261207-01/`と`docs/validation/rf-t00-run-20261207-02/`としてこのPR branchにcommitし、zip・sha256・manifest・execution correspondence・inventory類・`guarantee-map.md`等をPR上で参照できる形にした。-01側zipは246ファイル・sha256 `54517bfc9d46bdfdf8b775bd76fcfa71656d07db8cd944d6cd3deb9f09df661b`で、複製のhashはmanifest・zip間で相互に一致することを検証済み（T-DOC rc=0・13/13 pass）。-02側zipのsha256は`b5c5c340fd15580f8463050b06c4b02ffd000951d33857a7d3ace72db5c08f1a`。2026-12-08にPR #127（public repository、head `985e0d3093f17911919ae7bdd2e711b69b22ea55`）のraw URLから両zipを取得し、それぞれ記録済みのsha256と一致することを確認した。この外部取得確認をreviewer参照確認の記録とする。-01側は2026-12-08にWindows側で`execution-correspondence.md`・`README.md`・`docs-check-verification.log`を追加して再構成した。macOS/Linux aarch64をWindows/Linux x86_64値で補完していない

**既存の棚卸しコマンド**

```text
cargo metadata --locked --no-deps --format-version 1
cargo test --locked --tests -- --list
cargo test --locked --tests --features fuzzing -- --list
rg -n '#\[ignore|skip_unless_required|skip_e2e_test|skipping|SKIP:' src tests
rg -n -- '--test|--features|MCP_WRIT_REQUIRE_' .github/workflows
```

`--list`はテストを実行しない。M8のビルド測定用コマンドは`cargo test --locked --tests --no-run`であり、使用したfeatures等を一覧取得時と揃える。環境変数は共通手順に従い実行プロセスの範囲に限定する。

**保証対応表の必須列**

| 旧target・テスト名 | OS／feature／前提 | 固有の入力・境界・assertion | 残存先／移行先と維持するassertion | 処置と根拠 | 実行selector・証跡 |
|---|---|---|---|---|---|
| 実在する名前を記入 | `cfg`と必須ゲートも記入 | 許可・拒否、順序、資源回収等を区別 | 予定の名前は予定と明示 | 削除／統合／修正／保持／保留 | commit、環境、pass／fail／skip／0件、ログ |

**検証・完了条件:** 削除候補のすべてに対応先または保留理由があり、実行責任者・targetが記録で特定できる。GitHub Actionsの利用枠が無いため、責任確認や基準取得のために新規のCI実行は行わず、既存記録とローカル/コンテナ実行で完結させる。M8の測定手順を再実行できる。基準取得だけで製品保証が証明された扱いにしない。macOSとLinux aarch64の測定欠落はrun-20261207-02で解消し、証跡artifactは`docs/validation/rf-t00-run-20261207-01/`と`docs/validation/rf-t00-run-20261207-02/`として本PRに添付した。

**戻し方:** 計測と記録の追加だけに留め、製品動作・テスト判定は変更しない。手順に誤りがあれば基準値を再取得し、古い値を不採用として残す。

<a id="rf-t01"></a>

### RF-T01 重複削除とassertion整理

**目的・依存:** RF-T00後に、固有の検査を失わず登録重複と意味の弱いassertionを整理する。schema部分はRF05bの前に完了する。完全重複の削除とschemaの判断は別コミットにする。

**主な変更先:** [tests/common/kdl.rs](../tests/common/kdl.rs)、[tests/common/mod.rs](../tests/common/mod.rs)、[trajectory_cidr.rs](../src/auditor/checker/tests/trajectory_cidr.rs)、[warden/tests.rs](../src/warden/tests.rs)、[schema_validator/tests.rs](../src/auditor/schema_validator/tests.rs)、[tests/common_kdl.rs](../tests/common_kdl.rs)、関連workflowとtest matrix。

**タスク**

- [x] common KDLの9ケースを、入力とassertionを変えず、新規予定の単独integration target `common_kdl`へ移す準備をする。対象は`block_open_finds_line_initial_node`、`block_open_rejects_name_inside_longer_identifier`、`block_open_rejects_mid_line_name`、`block_open_skips_comments_and_strings`、`block_open_allows_trivia_between_name_and_brace`、`block_open_requires_a_brace`、`block_open_from_offset_stays_in_enclosing_block`、`matching_brace_skips_braces_in_comments_and_strings`、`named_insert_pos_lands_on_closing_line`。 → `tests/common_kdl.rs`へ9ケースを移動。移行前backupとbodyをdedent後にbyte単位で照合し、9件とも入力・assertion一致を確認（`static-checks.json`）。旧helper側の`#[cfg(test)] mod tests`は除去し、helper関数本体を含む残存prefixは移行前とbyte一致
- [x] 新targetは既存helperを必要な範囲で取り込み、テストのために製品の公開APIを増やさない。既存helperの`#[cfg(test)] mod tests`を取り込んだまま別の9ケースを追加して、再び二重登録する構造にしない。 → `mod common`の既存re-exportから`kdl_block_open`/`kdl_matching_brace`/`kdl_named_insert_pos`だけをuseし、製品crateの公開API追加なし。helper自体にはtest moduleを残さず、9ケースは`common_kdl` target側にだけ存在
- [x] 新targetをCI・Platform tests・Linux testsの該当する明示列挙とtest matrixへ登録する。9ケースは現在`manifest_fixtures`経由で[pr-checks.yml](../.github/workflows/pr-checks.yml)のGuard-rail testsでも実行されている。同workflowへ`--test common_kdl`を追加し、冒頭のCoverage記述も更新する。PRゲートから外す場合は、その判断と根拠を保証対応表に記録する。新targetの9ケースを実行してから共通helper内の旧テストmoduleを除去し、helperの関数本体は変えない。 → CI・Platform tests・Linux tests・PR checksへ`--test common_kdl`を登録し、Coverage記述とT-BASE手順も更新。test matrixへ`common_kdl`行を追加。WindowsとLinux x86_64 containerで`common_kdl` 9/9 pass。RF-T00から移譲された`denial_classification` owner判断は、重複除去後も残る`rf01_fixture_classification`の回帰保証を失わないためCI・Platform tests・Linux testsへ登録し、test matrixへ追加（PR checksのhost-independent guard-rail群には入れない）
- [x] `test_trajectory_omitted_leaves_behavior_unchanged`と`test_trajectory_off_allows_read_only_then_network`の本体・fixture・assertionが同一であることを再確認し、前者を削除する。[kdl_loader tests](../src/policy/kdl_loader/tests.rs)の`test_trajectory_omitted_defaults_off`は実際のKDL省略を検査するため保持する。 → 移行前backupで2関数bodyが完全一致することを確認し、`test_trajectory_omitted_leaves_behavior_unchanged`のみ削除。`test_trajectory_off_allows_read_only_then_network`と`test_trajectory_omitted_defaults_off`は保持。Windows・Linuxで`cargo test --locked --lib trajectory_` 37/37 pass
- [x] `test_apply_sandbox_noop_on_non_linux`の契約が`test_apply_sandbox_is_noop`に包含されることを確認し、前者を削除する。後者の「成功・反復成功・`sandbox_applied`がfalse」を維持し、現存する公開no-op API自体はこのPRで廃止しない。 → 後者が1回目成功・2回目成功・`!sandbox_applied.get()`を断言することを確認し、非Linux専用の重複を削除。deprecated no-op API自体は存続。Windows・Linuxで`cargo test --locked --lib test_apply_sandbox` 1/1 pass
- [x] schemaの`required_with_additional_properties_false_no_properties_rejects_extra`を確認する。現在は先頭の`name`の拒否で終了し、`extra`を検査していない。`additional_properties_rejected`と`required_with_additional_properties_false_no_properties_rejects_required_keys`等への保証の包含を確認して統合するか、`name`を許可したschemaにして`extra`の拒否位置を特定するケースへ修正する。採用した方針を対応表へ記録する。 → RF05b commit(`df2b962`)で「`name`を許可したschemaにして`extra`の拒否位置を特定する」方を採用。`required_with_additional_properties_false_rejects_the_extra_key`へ改名し、`properties:{"name":true}`の下で`at 'extra': additional property not allowed`を断言
- [x] schemaの「propertiesなし・requiredあり」の拒否は保持する。文言の一般的な部分一致だけで済ませず、移行先が意図する余分なキーを許可した場合に失敗することを確認する。製品validatorの評価順序・意味をテスト削減に合わせて変更しない。 → RF05b commitで`required_with_additional_properties_false_no_properties_rejects_required_keys`が`at 'name': additional property not allowed`を断言する形へ強化。削除・統合はせず拒否を保持
- [x] 全targetの登録名を取り直し、消えた名前と移行先をすべて説明する。新targetの9ケースが1箇所だけに登録されることと、helperを使う既存targetの動作を確認する。 → Windowsでdefault 3,306件／`fuzzing` 3,310件、Linux x86_64 containerでdefault 3,591件／`fuzzing` 3,595件へ再取得。旧`common::kdl::tests::*`は両OS・両featureで0件。対象9関数名は`common_kdl`に各1件だけ登録され、`test_trajectory_omitted_leaves_behavior_unchanged`と`test_apply_sandbox_noop_on_non_linux`は0件、残す`test_trajectory_off_allows_read_only_then_network`と`test_apply_sandbox_is_noop`は各1件。`denial_classification`には`rf01_fixture_classification`だけが残る。helperを直接使う`environment_e2e`はWindows・Linuxとも7/7 pass。`real_servers_e2e`の`filesystem` filterはWindowsで2/2 passしたが、node fixture未installのため両ケースとも早期returnであり、helper実行の主証拠にはしない。旧来の重複登録を持っていたtargetでは、Linuxが`kdl_policy_e2e` 37/37・`manifest_fixtures` 8/8・`policy_check_e2e` 34/34 pass。Windowsでは同target群78 pass・既知baseline失敗`check_tools_list_match_and_mismatch` 1件（RF-T00記録と同一のfixture tools/list fetch失敗、今回差分のhelper関数本体は不変）

**既存の対象別確認コマンド**

```text
cargo test --locked --lib trajectory_
cargo test --locked --lib test_apply_sandbox
cargo test --locked --lib additional_properties
cargo test --locked --test kdl_policy_e2e --test policy_check_e2e --test manifest_fixtures
```

移行後に追加するコマンドは`cargo test --locked --test common_kdl`。追加後の登録確認と実行に使う。filter付きコマンドは`--list`も確認し、0件を成功としない。

**検証・完了条件:** T-BASE、T-POLICY、該当lib testsを実行する。no-opの残存ケースはLinux・非Linux双方、KDL helperは対応OSで確認する。レビュー時のWindowsではKDLの225登録を9登録にし、trajectoryとwardenの各1登録と合わせて218登録を減らせる見込みだが、追加試験を含む最終件数の目標ではない。helper自体の各binaryへのコンパイルは残り得るため、削減率を高速化率としない。

**RF-T01実行記録（2026-12-08）:** 証跡は`.local/refactoring/RF-T01/run-20261208-01/`。T-BASEはWindowsで`cargo fmt --all -- --check`、workspaceとfuzz packageの`cargo clippy --locked --all-targets -- -D warnings`、`cargo test --locked --lib --bins --features fuzzing`（2,774 pass・2 ignored）、`module_layering` 16・`docs_check` 13・`capability_matrix` 6・`manifest_fixtures` 8・`common_kdl` 9、`RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps`がpass。`cargo test --locked --lib policy`は688 pass。Linux x86_64 containerでは`common_kdl` 9/9、`kdl_policy_e2e` 37/37、`manifest_fixtures` 8/8、`policy_check_e2e` 34/34、`denial_classification` 1/1、`trajectory_` 37/37、`test_apply_sandbox` 1/1、`additional_properties` 12/12、helperを直接使う`environment_e2e` 7/7がpass。Windowsのpolicy target群は78 passで、`check_tools_list_match_and_mismatch` 1件だけがRF-T00記録と同一の`server closed stdout without responding`で失敗した。製品コードとhelper関数本体はRF-T01で変更していないため、この1件はRF-T01時点では今回の回帰ではなく未解決のbaseline failureとして記録した。

**baseline failure追加対応（2026-12-08）:** 残存失敗を調査し、Windows AppContainerのdiscovery exact carveがscan済みのnative image dependency（`*.exe`・`*.dll`・`*.com`・`*.pyd`・`*.node`・`*.ocx`）へ`FILE_EXECUTE`を付けていなかったことが根本原因と特定した。staged Pythonは`python.exe`自体がruntime imageとして実行可能でも、隣接DLLがread-only exact grantのままなのでinitialize前に終了していた。`requires_execute_for_native_image`を共用し、通常のexact carveとcollapsed recursive fallbackの双方でnative imageへread+executeを付与するよう修正し、regression test `discovery_exact_native_images_require_execute_access`を追加した。修正後は`check_tools_list_match_and_mismatch`単独・`policy_check_e2e` 34/34・`windows_sandbox` filter 32 pass/1 ignored・`windows_profile` filter 62/62・workspace/fuzz clippy・`cargo test --locked --lib --bins --features fuzzing`（2,775 pass・2 ignored）がpass。

**戻し方:** target移行を戻す場合は旧moduleとCI selectorを同時に戻す。schemaの誤ったassertionへ戻して成功件数を回復しない。対象ごとに戻せる差分にする。

<a id="rf-t02"></a>

### RF-T02 成功判定とWindows・symlink実機検証の修正

**目的・依存:** RF-T00後、RF-T01と並行可能。起動失敗・未実行を成功とする経路を直し、RF09の前提を整える。製品不具合が露見した場合は別の修正PRで解消し、該当保証の未検証を残したままRF09を完了しない。

**主な変更先:** [windows_sandbox.rs](../src/warden/windows_sandbox.rs)のtests、[testutil.rs](../src/testutil.rs)、[tools_list.rs](../src/legislator/tools_list.rs)のtests、[container/runner/tests.rs](../src/container/runner/tests.rs)、[development.md](development.md)のPlatform sandbox verificationと前提不足の説明。必要なprobe fixtureはテスト用途に限定する。

| Windowsの対象テスト | 修正する判定と維持する検査 |
|---|---|
| `test_spawn_sandboxed_with_default_policy` | 起動エラーを見逃さず、正常終了を確認 |
| `test_sandbox_blocks_write_outside_allowed` | probe成立とアクセス拒否を確認。ファイル不存在だけに依存しない |
| `restricted_env_does_not_inherit_sentinel_and_uses_private_tmp` | 応答の取得成功を確認してsentinel非継承とprivate tmpを判定 |
| `acl_grant_allows_write_and_drop_restores_denial` | 許可時の対照と復元後のprobeを成立させ、ACL復元を確認 |
| `sandboxed_workload_cannot_spawn_children` | 偶発的な子起動失敗から、子孫の隔離・回収を検査する代替へ置換 |
| `try_wait_reports_running_and_natural_exit` | 起動成功、稼働中の`None`、自然終了の実exit codeを確認 |

**タスク**

- [x] 各テストのspawn／wait／read失敗と早期returnを一覧化する。OS機能、権限、fixture、TEMPの空白などの前提をspawn前に検査し、既知の前提不足だけを`skip_unless_required`等へ渡す。任意のspawnエラーをskipへ変換する修正にはしない。 → `.local/refactoring/RF09/run-2026-11-22-01/inventory.md`（RF09コミットで実施）、`require_appcontainer()` が `AppContainerSandbox::new` を1回probeし前提不足のみ `skip_unless_required` へ（`windows_sandbox.rs`）
- [x] `MCP_WRIT_REQUIRE_E2E_TESTS=1`では前提不足を失敗とする。前提を満たした後の起動失敗、応答不正、read／wait失敗、タイムアウトはゲートの有無にかかわらず失敗とする。fixtureの引用・cwdの不備をアクセス拒否と取り違えない。 → `skip_unless_required` はゲート下で panic（`testutil.rs`）、`require_appcontainer` は生 `CreateAppContainerProfile` の HRESULT を分類し既知の前提不足（E_ACCESSDENIED/PRIVILEGE_NOT_HELD/NOT_SUPPORTED）のみ skip・予期しないエラーは panic、probe通過後の spawn/wait/read は全て `expect`／`panic`
- [x] 否定probeは、同じ操作が許可された条件では成功する対照を持たせる。拒否側ではfixtureが操作まで到達した証拠、操作のエラー、プロセスの終了状態を確認する。表示言語依存のstderr部分一致だけを唯一の根拠にせず、必要ならprobeで安定した結果を返す。 → `test_sandbox_blocks_write_outside_allowed` に read_write 付与の陽性対照を用意し、同一ファイルへの書込成功・内容・終了状態と、拒否側の子probeの `child_write=denied:5`・終了状態・ファイル不在を照合した。
- [x] ACL復元テストの第2段階の`if let Ok(child)`を除き、起動と応答を必須にする。第1段階の成功、grant記録、第2段階のアクセス拒否、元のACLへの復元、残存資源を確認する。共有ディレクトリへ恒久的なgrantを残さない。 → `acl_grant_allows_write_and_drop_restores_denial` で phase1/2 spawn 必須化、grant 記録とSIDのACE除去を調べ、復元後の同一操作で子probeが返すOSエラー5と終了状態を検査した。
- [x] 子プロセス禁止を前提にした旧ケースを置換する前に、許可cwd・適切なstdioで子を確実に起動するfixtureを用意する。子の作成成功を確認したうえで、同じtoken・Jobの隔離制約、禁止ファイルと通信へのアクセス拒否を実動作で検査する。通信の対照には動作確認済みのローカルendpoint等を用い、相手不在による失敗を拒否の証拠にしない。 → Hyper-Vの `tool_spawn_child` 実機試験（起動ID `01a22fb4-c0cc-7491-9f8f-5470d560bc39`）で、許可されたプロセスがVM内の `127.0.0.1:49157` へ接続し、同じソケットでacceptに成功した。リスナーを開いたまま同じ宛先へ接続したAppContainerの親と子はともに10013で拒否された。書込・通信の両方の子でAppContainer tokenとWarden Jobへの所属を確認した。禁止ファイルへの書込はエラー5で拒否され、ファイルは残らなかった。陽性対照と宛先を `metrics.json` に、子と親の判定を同じ起動IDの試験ログに記録した。
- [x] 親終了時の製品cleanupとJob解放で子孫が回収されることを確認する。親が先に終了して子だけが継続するfixtureを含め、子の自然終了では通らない条件にする。PID等で存続と消滅を追跡し、テスト自身が失敗した場合も作成したプロセス・ACL・一時物を回収する。 （Windows実機の `finished_workload_leaves_a_live_descendant_for_job_teardown` で親ハンドルの終了コード0と、同じWarden Jobに属する子孫の生存を同時に確認した。製品終了処理後は同じ子孫ハンドルの終了コード1、Jobのactive process数0を確認。独立10回とも成功した。CLI経由の回収は `winiso_product_orphan_descendant_cleanup` でも確認した。）
- [x] 代替の実機ケースが通ってから`sandboxed_workload_cannot_spawn_children`を置換する。golden reportの`gc_killed`だけで代替しない。AppContainer／Jobの子作成と、Hyper-V等の別backendのprocess limit契約を混同しない。 → 上記Hyper-Vの実行記録を確認後、作業ディレクトリに依存した `cmd` の起動失敗を期待する旧テストを削除した。子孫の隔離はHyper-V leg-9、親終了後のJob回収はWindowsネイティブの `finished_workload_leaves_a_live_descendant_for_job_teardown` で検査する。
- [x] tools-listの`carve_root_symlink_resolves_to_real_tree`、`carve_skips_symlink_entries`、`carve_unresolvable_reparse_root_fails_closed`、`carve_dir_refuses_reparse_root`のsymlink作成失敗returnを共通の前提判定に寄せる。既存のgrant／秘密パス／fail-closedのassertionは保持する。 → 4件とも `skip_unless_required` へ統一（`tools_list.rs`）
- [x] container runnerの`log_share_refuses_artifact_through_plain_spelled_share_link`も同じ方針へ直す。このケースはWindows専用である。tools-listは対応するLinux・macOS・Windows、runnerはWindowsで実行し、Unix側の別形状の既存ケースも残す。テストを通す目的で自動昇格やsandbox緩和を加えない。 → `container/runner/tests.rs` の symlink skip を `skip_unless_required` へ統一
- [x] 変更した判定経路ごとに代表的な前提不足・起動失敗・応答不正・タイムアウトを制御して与え、必須ゲート下で失敗することを確認する。全live testに同じ故障の直積を追加せず、共通判定と固有のprobe経路を必要な範囲で検査する。 → Windowsの独立したテスト用コピーで3ケースの入力だけを変更した。AppContainer前提成立後、存在しないexeで起動に失敗（OSエラー2）、環境probeの応答に `SENTINEL=` がなく失敗、自然終了probeが5秒以内に終了せず失敗した。3件とも必須ゲートあり／なしで終了コード101、skipなし。前提不足の対照（空白入りTEMP）は必須時101、任意時のみskip。元の入力は旧ケース削除前に7/7成功。入力差分・実行ログは `.local/refactoring/RF09/t02-negative-runs-20261201/` に保存した。
- [x] 修正したコードと同じPRで、development.mdの「Windows spawn失敗をログに出してpassする」という現状説明を更新する。既知の前提不足のみ明示skip、必須ゲート下では失敗、前提成立後の予期しないspawn／probe失敗は常に失敗、という区別を記す。検証済みOSの範囲と前提権限も維持し、skipされた経路を保証済みと記載しない。 → `development.md` の記述を前提 probe + 必須ゲートの説明へ更新済み

**追補（2026-12-10、マージ後の監査による修正）:** 上記の完了後に残っていた点を直した。実行記録と故障注入のログは `.local/audit-20261210/rf-t02/` に置いた。

- symlink作成の前提判定を `testutil::symlink_fixture_available` に集約した（tools-list 4件、runner 1件、`windows_profile` のACLテスト5件）。権限不足・非対応だけをskipへ渡し、それ以外の作成失敗はテスト失敗とする。skipの理由にはOSのエラーを含める。Windowsではstdのkindが `Uncategorized` になるrawエラーを個別に判定する。`ERROR_PRIVILEGE_NOT_HELD`(1314)に加え、reparse pointを表現できないファイルシステムやfilter driverが返す `ERROR_INVALID_FUNCTION`(1)と `ERROR_NOT_SUPPORTED`(50)も前提不足とする。rawコードを使う回帰テストを `testutil` に入れた。
- `require_appcontainer` を `testutil` へ移し、probe結果だけをキャッシュする。前提不足のときは呼び出したテストごとに `SKIP:` を出す。`windows_proc` の子孫テスト2件も同じprobeを通す。
- `test_spawn_sandboxed_with_default_policy` の待機に10秒の期限を付けた。`test_resolve_launch_env_shebang_resolves_via_path` の無言returnを `skip_unless_required` へ直した。
- 子孫の隔離をHyper-Vなしで検査する `spawned_descendant_inherits_appcontainer_job_and_denials` を追加した（fixtureは `tests/fixtures/windows_isolation/descendant_write_fixture.rs`）。起動できた子について、WardenのJobへの所属、親と同じAppContainer SIDのtoken、未許可ディレクトリへの書込拒否（エラー5、ファイルなし）、通信capabilityなしでの接続拒否（10013）を確認する。対照は、許可ディレクトリへの書込成功と、通信capabilityを与えた起動でfixture内のlistenerへの接続が成功し、そのlistenerがacceptしたこと。AppContainerからホストloopbackへの接続はcapabilityと独立に遮断されるため、listenerは同じAppContainer内のfixture親に置く。同じAppContainer内loopbackはcapability gateを通らないため、この対照は接続・報告経路の確認であり、capability拒否の判定は非loopback宛先への10013で行う。capabilityが実際にトークンへ載ったことと子孫へ継承されたことはloopback対照では観測できないため、駐車中の子孫とleader双方のトークンを `TokenCapabilities` で照会し、policyが選択するcapability SID集合（`capabilities_for_policy` と同じproduction対応表から引く）と双方の実集合が完全一致することを直接確認する。空の選択（封じ込め起動）も含めた完全一致とするのは、過剰付与（例えば `privateNetworkClientServer` が紛れ込む）は非loopbackへの10013 probeでは観測できないためで、これによりcapabilityの欠落と過剰の双方を検出する。capability SIDは `TokenGroups` には出ず `TokenCapabilities` だけに出る。`child_net_out=ok` とlistenerのacceptがそろった場合だけを成功とし、10013以外の接続拒否やtimeoutも成功扱いしない。禁止先を許可した場合と通信を許可した場合の故障注入で、どちらもテストが失敗することを確認した。`build_security_capabilities` がcapabilityを全て落とす故障注入と、封じ込め起動へ `internetClientServer` を過剰付与する故障注入（`left: ["S-1-15-3-2"], right: []` で検出）で、どちらもテストが失敗しトークン検査が実効性を持つことを確認した。Hyper-V leg-9は実機検証として残す。

**確認コマンド:** 必須前提を用意し、対象プロセスに`MCP_WRIT_REQUIRE_E2E_TESTS=1`を設定して実行する。

```text
cargo test --locked --lib warden::windows_sandbox::tests -- --nocapture
cargo test --locked --lib carve_ -- --nocapture
cargo test --locked --lib log_share_refuses_artifact_through_plain_spelled_share_link -- --nocapture
cargo test --locked --lib warden::windows_proc::tests -- --nocapture
```

Windows以外ではWindows専用filterの0件を実行済みとしない。修正したケースを単独と通常並列で動かす。必要なプロセス環境lockは維持し、直列実行だけで並列時の干渉を隠さない。

**検証・完了条件:** T-BASE、T-LAUNCH、対象のpolicy／report検査を実行する。正常probeの成立、実際の拒否、ACL復元、子孫回収の証跡が揃い、必須環境で対象ケースにskipがない。修正で増える実行時間は検証の回復コストとして記録し、M8の高速化と分ける。

**戻し方:** fixtureやhelperの変更は個別に戻せるようにするが、起動失敗の黙殺やファイル不存在だけの判定へ戻さない。製品不具合を直すまで該当作業は未完了とし、旧テストのgreenを完了根拠にしない。

<a id="rf-t03"></a>

### RF-T03 Inspector target・fixtureと純粋なself-test判定の統合

**目的・依存:** RF-T01後に実施する。Inspector部分はRF10-INSPECTの解析変更完了後に移行する。target移動、fixture共通化、ケース自体の統合は段階を分け、失敗原因を切り分けられる状態を保つ。

**主な変更先:** [main.rs](../tests/inspector_contracts/main.rs)を入口とする`tests/inspector_contracts/`（[analysis_state.rs](../tests/inspector_contracts/analysis_state.rs)、[linux_aarch64.rs](../tests/inspector_contracts/linux_aarch64.rs)、[macho.rs](../tests/inspector_contracts/macho.rs)、[fixture_support.rs](../tests/inspector_contracts/fixture_support.rs)）、[tests/self_test.rs](../tests/self_test.rs)、[self_test_warden.rs](../src/legislator/self_test_warden.rs)、[self_test_auditor.rs](../src/legislator/self_test_auditor.rs)、CI／Platform tests／Linux testsとtest matrix。

**タスク**

- [x] Inspectorの現行13・24・35件、計72ケースの名前と入力条件を保存する。環境変数、CWD、静的変数、lock、`OnceLock`等を確認し、同じtest processに置いても独立性が成立することを確認する。 → 移行前sourceを`.local/refactoring/RF-T03/run-20261211-133731/inventory/`へhash付きで保存し、`inspector-test-names.txt`へ13+24+35件を記録。環境変数・CWD・可変static・lock・`OnceLock`のreviewでは共有状態への依存を見つけず、メモリ内bytesとimmutable fixtureだけなので同一processで独立と判断（`inventory/independence-and-fixture-notes.md`）
- [x] 新規予定の`tests/inspector_contracts/main.rs`を入口とする単一targetへ、72ケースを入力・assertion不変で移す。解析状態、Linux AArch64、Mach-O、fixture supportのmoduleへ分ける。OS機構を実行するE2Eまで全て一つのbinaryへ集約しない。 → `main.rs`から`analysis_state`・`linux_aarch64`・`macho`・`fixture_support`へ分けて移動。最初の`#[test]`から末尾までの領域は旧ファイルとbyte一致（`verify-test-regions.txt`）。OS機構E2Eはこのtargetへ移していない
- [x] 新targetで旧新のケース対応を確認し、通常並列と単独実行を行う。失敗時にケース名と入力条件が分かる診断を残す。この段階では類似ケースを削除しない。 → `verify/case-correspondence.*`で72/72件の対応を確認し、missing/extraなし。Windowsで通常並列72/72、serial 72/72、72件それぞれの単独process実行も全てrc=0。類似ケースは削除していない
- [x] RF10-INSPECTの解析変更(ELF parse共有と文字列走査の逐次化)完了後にこの移行を実施する。新targetの72ケースが変更済みコードでpassすることが移行の完了条件であり、移行でfixtureが変わる場合はRF10時点のM6計測(Windows small fixtureは`.local/refactoring/RF10/run-20261205-174304/`、macOSのMach-O・大入力は`.local/refactoring/RF10/run-20261205-221317-macos/`)と直接比較できないことを記録する。 → RF10完了後のHEADで移行し、WindowsとLinux x86_64 containerで72/72 pass。管理fixtureファイルは不変で、共有builderの生成bytesも旧builderと一致したためRF10時点のfixture入力は変わっていない
- [x] P4／P5の`elf64_with_section`の共通化を別段階で行う。`.shstrtab`位置が`0x180`と`0x1b0`で異なる理由を確認し、長い後方探索に必要な容量・section配置を引数または明示計算で保持する。単に片方の定数へ統一しない。 → `fixture_support::elf64_with_section`が`shstrtab_off`を明示引数に取り、旧P4は`0x180`、旧P5は後方windowが`0x100..0x1a8`を使うため`0x1b0`を保持。重なりはbuilder内でassertする
- [x] 生成bytes、または同等性を説明できるsection配置・命令列を旧fixtureと比較する。解析結果の順序、重複排除、切詰め、Partial、境界を再実行してから旧builderを除去する。P4冒頭のAArch64をUnsupportedとする古い説明は現状に合わせ、対応済み挙動の試験は残す。 → 旧builderを抽出した検証programと共有builderの生成vectorがno-text・x86/AArch64・rename・size override・zero-length・0xa8-byte backward windowでbyte一致（`inventory/verify-elf-builder.log`）。72件の通常・serial・単独・Linux実行後に旧builderを除去し、P4冒頭説明だけを現行のAnalyzed/Partial契約へ更新した
- [x] self-testの`jsonrpc_policy_error_is_never_warden_pass`とlib側の`jsonrpc_policy_error_is_not_warden_pass`、`success_result_with_permission_denied_text_is_not_warden_pass`と`success_result_mentioning_permission_denied_is_not_warden_pass`の入力差を比較する。分類結果だけでなく`is_policy_jsonrpc_error`等のassertionも対応付け、固有の入力をlib側へ移してからintegration側を削除する。 → `(path not allowed)`入力と`result:{ok:true,text:"permission denied / EACCES"}`入力をそれぞれlib側の配列へ追加し、`is_policy_jsonrpc_error`／`jsonrpc_has_success_result`と最終verdictのassertionを両入力へ適用。integration側の純粋分類2件を削除（`verify/self-test-correspondence.md`）
- [x] `deny_tool_probe_does_not_need_a_child`と`deny_tool_is_auditor_pass`はchecker label等の差を確認して採否を決める。差を移行できない場合は保持する。spawn、`run_self_test`、実際の拒否、report出力を通すE2Eは維持する。 → detailがchecker labelまたはskippedであること、wardenを名乗らないことをlibの`deny_tool_is_auditor_pass`へ移して採用し、integration側の純粋判定を削除。spawn・`run_self_test`・report出力のE2Eは残し、Windows 2/2、Linux privileged container 3/3、`generate_policy_self_test_cli_runs` 1/1を確認
- [x] 3つの旧Inspector targetを新targetへ置き換え、workflowのmodule filter、test matrix、開発コマンドを更新する。新targetがCIで実際に実行されることを確認後、旧rootファイルを除く。旧selectorの検索結果は歴史文書と現在の実行設定を区別して確認する。 → CI・Platform tests・Linux testsの明示列挙を`--test inspector_contracts`へ更新し、WindowsとLinux x86_64 containerで同selectorを実実行した。さらに`workflow_dispatch`で起動したGitHub Actions CI run 48820010760（commit `54db5e3`、https://github.com/strumbyte/mcp-writ/actions/runs/48820010760）のIntegration testsで`tests/inspector_contracts/main.rs`が72/72 passしたことを確認した。確認後に`tests/inspector_arm64_p4.rs`、`tests/inspector_arm64_p5.rs`、`tests/inspector_macho_p6.rs`を削除し、test matrixのlegacy fallback行も除去した。旧selectorはarchive/RF-T00証跡とこの節の移行前記録に残るが、現在のworkflow selector・test matrix・開発コマンドではない

**移行前に使用した確認コマンド（当時の記録。旧targetファイルは削除済みで、現在のworkflow selectorではない）**

```text
cargo test --locked --test inspector_arm64_p4 --test inspector_arm64_p5 --test inspector_macho_p6
cargo test --locked --test self_test
cargo test --locked --lib self_test
rg -n 'inspector_arm64_p4|inspector_arm64_p5|inspector_macho_p6' .github docs Cargo.toml
```

移行後のInspector確認は`cargo test --locked --test inspector_contracts`である。`--list`で移行名を確認し、機械的な総件数だけで入力バリエーションの維持を判定しない。旧selectorの文字列はarchive/RF-T00証跡とこの移行前記録に残るが、workflowとtest matrixの現在の実行設定ではない。

**検証・完了条件:** T-BASE、T-INSPECT、self-testに関係するT-LAUNCHとT-REPORT。Inspectorの移動直後は72ケースを維持する。その後の統合は保証対応表で根拠を示す。M8でcompile／link、warm実行、共有状態の影響を記録する。

**RF-T03実行記録（2026-12-11）:** 証跡は`.local/refactoring/RF-T03/run-20261211-133731/`。WindowsのT-BASEでは`cargo fmt --all -- --check`、workspace/fuzz packageの`cargo clippy --locked --all-targets -- -D warnings`、`module_layering` 16/16、`docs_check` 13/13、`capability_matrix` 6/6、`manifest_fixtures` 8/8、`common_kdl` 9/9、`RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps`がpass。`cargo test --locked --lib --bins --features fuzzing`は2,837 pass・2 ignoredのうち2件が失敗したが、未変更HEADのarchive copyでも同じ2件（`discovery_starts_protected_windows_powershell`・`test_fetch_tools_list_timeout`）が同じ`UOPProviders` AppContainer access errorで失敗することを確認した。これはRF-T03差分外のhost baseline failureとして記録したが、後続のreview対応で製品修正し、Windows lib 2,848件pass・0失敗を確認した。`docs_check`はarchive内の旧P4リンクを歴史記録としてplain textへ変えて通した。

T-INSPECTはWindowsで`inspector_contracts` 72/72とinspector lib 146/146、Linux x86_64 privileged containerで`inspector_contracts` 72/72がpass。self-test関係はWindowsでintegration 2/2・lib self-test 22/22・`generate_policy_self_test_cli_runs` 1/1、Linux x86_64 privileged containerでintegration 3/3・lib self-test 22/22がpass。非 privileged WSLの`v3_policy_self_test_still_spawns`はwritable cgroup v2がないため失敗し、RF-T00と同じ環境制限の証拠として扱った。T-LAUNCH関係はWindowsで`workload_hash_e2e` 6/6、`environment_e2e` 7/7、`path_resolution_e2e` 6/6、`integration` 12/12、`self_test` 2/2、Warden lib 222/222がpass。T-REPORT関係は`plan_report_e2e` 28/28、`capability_matrix` 6/6、`diagnostics_e2e` 3/3、`policy_check_e2e` 34/34がpass。

GitHub ActionsのCI確認は、`workflow_dispatch`で起動したrun 48820010760（commit `54db5e3`、https://github.com/strumbyte/mcp-writ/actions/runs/48820010760）で実施し、Integration testsが`--test inspector_contracts`を含むコマンドを実行して`tests/inspector_contracts/main.rs` 72/72 passした。抽出ログは`.local/refactoring/RF-T03/run-20261211-133731/verify/final-ci-cleanup/ci-inspector-evidence.txt`に保存した。この確認後に旧rootファイルを削除した。

登録一覧は、旧rootファイルを削除した移行直後の測定では、未変更HEADのarchive copyで3,372件・entryのあるtarget 38・running section 45、移行後ツリーで3,369件・entryのあるtarget 36・running section 43だった。Inspector旧target名を新moduleへ正規化した比較では、消えた登録は`self_test::jsonrpc_policy_error_is_never_warden_pass`、`self_test::success_result_with_permission_denied_text_is_not_warden_pass`、`self_test::deny_tool_probe_does_not_need_a_child`の3件だけで、追加・残存不一致はない。減った2 sectionは旧Inspector 3 binaryから新1 binaryへの統合分である（`verify/registration-before-after.json`）。なおCI確認まで旧rootファイルを残すreview対応中は旧targetも登録されたため、この3,369件はその時点のworking treeの登録総数ではない。最終cleanupで旧rootファイルは再び削除した。最終cleanup後のWindows再測定では3,390件・entryのあるtarget 36・running section 43で、`inspector_contracts`は72件、旧Inspector targetは0件だった（`verify/final-ci-cleanup/windows-test-list.summary.json`）。3,369件からの21件増はreview対応に伴うlib側の登録増加であり、`inspector_contracts`の登録数は72件で変わっていない。

M8は旧rootファイルを削除した移行直後の測定として、空の専用`CARGO_TARGET_DIR`で`cargo test --locked --tests --no-run`がdefault 78.789秒、`fuzzing` 84.510秒（ともにrc=0、host registry cache使用）。warm実行はWindowsで`inspector_contracts`通常並列wall 0.299秒・test本体0.11秒・1 section、serial wall 0.417秒・test本体0.23秒。RF-T00の旧3 targetはwall 0.47秒・3 sectionsだったが、HEADが異なるため速度改善率とはしない。72件の単独process実行は全て成功し合計wall 0.972秒・最大0.095秒。環境変数・CWD・可変static・lock依存がなく、同一processの通常並列・serial・単独processのいずれでも失敗がないため、target統合による共有状態干渉は観測されなかった。Inspectorのfixture rustc起動数は0。peak memoryは短時間processのため未測定。GitHub Actions上の新規実runはworkflow_dispatchのCI run 48820010760で取得し、inspector_contracts 72/72 passを確認した。このM8値は旧rootファイルを削除した移行直後の測定であり、review対応を含む最終treeのcompile時間ではない。CI確認まで旧rootファイルを残した期間は旧target分のcompile/test登録が増えていたが、最終cleanupで旧rootファイルは削除した。

**戻し方:** 新targetから旧3 targetへ戻す際はworkflowとtest matrixも同時に戻す。fixture配置が変わった場合はbuilderだけを戻せるよう、移動と共通化を分ける。self-testの固有入力を欠落させない。

<a id="rf-t04"></a>

### RF-T04 open-path fixtureビルド共有（測定後に採否決定）

**目的・依存:** RF-T00のM8で重複ビルドの寄与を確認した後に採否を決める。RF-T02の「前提不足とコンパイル・実行失敗を分ける」方針に従う。高速化が不明確、または共有管理の複雑さに見合わなければ保留する。

**現状・主な変更先:** [common/binaries.rs](../tests/common/binaries.rs)の`compiled_open_path_fixture`はtest binaryごとの`OnceLock`で、`diagnostics_e2e`、`path_resolution_e2e`、`workload_hash_e2e`間のビルドは共有しない。[tests/self_test.rs](../tests/self_test.rs)のLinux専用`compile_open_path_server`は別実装である。fixture本体は[open_path_server.rs](../tests/fixtures/mcp_servers/open_path_server.rs)。

**タスク**

- [x] 各呼出側のsource、compiler引数、生成先、起動前のpin、ACL変更、cleanupを列挙し、同一成果物を利用できる組合せを確定する。M8でrustcの起動回数と寄与時間を測る。 → 呼出側は`diagnostics_e2e`・`path_resolution_e2e`・`workload_hash_e2e`・Linuxの`self_test`で、sourceは共通の`open_path_server.rs`、compiler引数は`rustc -O`のみ。Windowsの`self_test`は従来どおりPython fixtureでnative rustcは0回、sandboxed legとtamper legはper-test copyを使い、共有artifactへACL変更や書込みを行わない組合せだけを共有対象にした。M8ではcache entry生成数をfixture rustc起動数として記録した
- [x] 共有を採用する場合は、テスト実行単位のビルド成果物を先に生成する方法と、各targetからの自動生成fallbackを設計する。新しい環境変数やhelperはこのPRで定義・文書化し、存在しない起動方法を前提にしない。 → `tests/common/open_path_fixture.rs`に`compiled_open_path_fixture_detailed`を実装し、`open_path_fixture_cache` targetの`prebuilds_shared_open_path_fixture`をprebuild入口にした。`MCP_WRIT_OPEN_PATH_FIXTURE_CACHE`でrun専用cacheを指定でき、未指定時はOSごとのper-user cacheを使う。どちらも使えない場合は各targetが信頼できるprivate fallbackを自動生成する。環境変数と運用は`docs/development.md`へ記載した
- [x] source hash、compiler version、target、flagsを識別情報に含める。run専用の信頼できるディレクトリへ一時生成し、完了した成果物のみ原子的に公開する。並列初回buildや中断で部分的な実行fileを取得しない。 → fingerprintはschema、source SHA-256、`rustc -vV`の全bytes、host triple、flagsをlen-prefix付きでhashした値。buildはcache root直下の一意なstaging directoryへ行い、exe・pdb・identityを検証してread-onlyにした後、fingerprint名へのdirectory renameで公開する。公開はfingerprintごとのfile lockとprocess内mutexで直列化し、中断stagingやpartial final entryはhitとみなさない
- [x] 所有者・権限・パスと成果物の同一性を確認する。存在確認だけで任意の実行fileをcache hitとしない。検証から実行までの差替えを避け、既存のworkload pinやpath安全性検査を省かない。 → cache hit前にplain directory／plain file、ownerとwrite権限、reparse/symlink、`require_trusted_source_file`による祖先・leafのtrust、manifestのschema/source/target/flags、`rustc-vv.txt`、artifact長とSHA-256、全出力のread-onlyを検査する。既存のpin・path検査はconsumer側に残し、sandboxed legやhash/tamper legは専有copyを経由する
- [x] 共有元を読み取り専用のビルド成果物に限定する。ACLや内容を変更する試験は専有ディレクトリへのコピーを使い、共有artifactのDACLを変更しない。データ、sandbox、session、grantは各テストが所有する。 → publish後のexe・pdb・identity・compiler記録はread-only。`workload_hash_e2e`は`copy_exe_for_tamper`でbytesだけを新規fileへコピーしてからpin/tamperし、`path_resolution_e2e`のsandboxed legも従来どおり専用binへcopyする。共有artifact自体のDACLや内容は変更しない
- [x] cache miss、source／toolchain／flags変更、並列生成、中断、破損・差替えを代表ケースで確認する。異常時は誤ったartifactを実行せず、失敗または信頼できる場所への再構築となるようにする。 → `open_path_fixture_cache`でcache key差異が別entryになること、process内とmarker付きcross-processの並列初回buildでbuilder／publishが1件だけになり残りがhitになること、partial final entryをhitとみなさずcache-owned entryは検証済みbuildで置換すること、破損entryを実行せず検証済みの再構築へ置き換えることを確認した。さらにWindowsとLinuxで3つの`cargo test` processを同じcold cacheへ同時起動し、全pass・publish 1件を確認した。実fixtureに構文誤りを注入した故障注入ではcompile failureがtest failureになりskipは0件だった
- [x] `cargo test --test <target>`単独でも自己完結させる。fixtureのコンパイル失敗をskipによる成功へ変えない。cleanupはそのrunが所有するパスに限定し、利用中の他targetの成果物を消さない。 → 各consumerはcold cacheから自動生成でき、compiler failureは`CompileFailed`としてpanic／test failureへ伝える。cache使用不可だけは信頼できるprivate fallbackへ分離し、staging以外のrun外cacheや他target利用中の成果物は削除しない
- [x] 単独target・通常並列の双方で機能を確認し、M8を同じ保証・cache状態で比較する。shared cacheの初回／hitと従来方式の比較を区別し、hit値だけで改善を主張しない。 → WindowsとLinuxでcombined、cold single、hit singleを分けて測り、Windowsではdirect rustc＋warm hitによる従来方式emulationとcold sharedを交互実行した。採否判断はcold shared対従来方式の差を主軸にし、hit値は別欄に記録した

**既存の影響target確認**

```text
cargo test --locked --test diagnostics_e2e --test path_resolution_e2e --test workload_hash_e2e --test self_test
```

各targetの単独実行も行う。Linux専用self-testビルドとWindowsのACL操作は、それぞれ該当OSで確認する。

**検証・完了条件:** T-BASE、T-LAUNCH、M8。安全な成果物利用、単独fallback、並列実行、cleanupを維持し、時間短縮が実測で確認できる。採用しない場合も根拠を記録すれば調査は完了とし、実装完了とは区別する。

**RF-T04実行記録（2026-12-12）:** 証跡は`.local/refactoring/RF-T04/run-20261212-01/`。採否は**採用**とした。初回実装はproduction codeに触れず、`tests/common/open_path_fixture.rs`、専用target`open_path_fixture_cache`、4 consumerの統合、CI／Platform tests／Linux testsへの明示target登録、`development.md`とtest matrixの更新に閉じた（これは初回実装時点の記録であり、後続レビュー修正で限定的なproduction `fspriv`検証が追加された）。WindowsのT-BASEは`cargo fmt --all -- --check`、workspaceとfuzz packageの`cargo clippy --locked --all-targets -- -D warnings`、lib 2,864 pass・2 ignoredとbin 1 passの`cargo test --locked --lib --bins --features fuzzing`、`module_layering` 16/16、`docs_check` 13/13、`capability_matrix` 6/6、`manifest_fixtures` 8/8、`common_kdl` 9/9、警告をerrorにした`cargo doc --locked --no-deps`がpass。T-LAUNCHの直接関係targetは、Windowsで`workload_hash_e2e` 6/6、`environment_e2e` 7/7、`path_resolution_e2e` 6/6、`integration` 12/12、`self_test` 2/2、Linuxのdelegated環境で`workload_hash_e2e` 7/7、`environment_e2e` 7/7、`path_resolution_e2e` 4/4、`integration` 12/12、`self_test` 3/3がpass。`open_path_fixture_cache`はWindows・Linuxとも7/7。macOS runnerで実行されるtargetのcompile確認として、Windows hostからの`cargo check --locked --target x86_64-apple-darwin --test open_path_fixture_cache`もpassした。構文誤りを入れた実fixtureの故障注入では`prebuilds_shared_open_path_fixture`がrc=101・0 pass/1 fail・skip診断0件となり、compile failureがskipへ変わらないことを確認した（`compile-failure-injection.json`、注入後はbyte一致で復元）。cache snapshotでは`identity.txt`にschema/source SHA-256/target/flags/artifact SHA-256/長さが入り、exe・pdb・identity・`rustc-vv.txt`がすべてread-onlyだった。同一cold cacheへ`diagnostics_e2e`・`path_resolution_e2e`・`workload_hash_e2e`の3 cargo processを同時起動するcross-process確認では、Windowsで3.125秒・全pass・publish 1件、Linuxのdelegated環境で5.440秒・全pass・publish 1件だった（`post/parallel-process-first-build.json`と`linux-evidence/post/parallel-process-first-build.json`）。

Linux x86_64はWSL2（kernel 6.18.58.1-microsoft-standard-WSL2）、uid/gid 1000、Node v22.11.0で確認した。非privilegedのままではcgroup v2へ書けず`v3_policy_self_test_still_spawns`が環境制限で失敗するため、測定時だけroot wrapperが`/sys/fs/cgroup`と`cgroup.procs`をuid/gid 1000へchownし、`setpriv --reuid=1000 --regid=1000 --clear-groups`で実行した。終了時にroot:root・dir mode 755・procs mode 644へ戻したことを各run後に確認した。WSLではsource cgroupが`/non-systemd`のため、directoryだけでなくroot `cgroup.procs`のwrite権限も必要だった。このdelegated環境でcombined 19/19・skip診断0件、`open_path_fixture_cache` 7/7がpass。cold singleの初回では`self_test` 3回中1回が同じcgroup unavailableで失敗したが、fixture実行前のsandbox policy stageの失敗であり、所有権は戻っていなかった。filtered repeat 8/8とfull cold rerun 3/3がpassしたため、WSL delegationの間歇的な環境 flakeとして初回logを`self-test-single-cold-3.cgroup-flake.stdout`に残し、最終測定は全passのrerunを使う。

Windowsの実装前baselineはcombined 4.981秒・fixture rustc 3回・17/17、単独targetはdiagnostics 0.861秒・path 0.943秒・workload 2.950秒・self 0.349秒だった（各1回）。最終treeではdirect rustc中央値0.592秒、prebuild 0.943秒・compile 1回、combined hit中央値4.218秒・compile 0回・17/17、combined cold中央値4.796秒・compile 1回・17/17。採否の主 evidence は交互実行したpaired比較とし、従来方式emulation（3 consumer分のdirect rustcを直列実行後に同じcombinedをwarm cacheで実行）中央値5.222秒・compile 3回に対し、cold shared中央値4.133秒・compile 1回で、差の中央値は-1.077秒（約21%短縮、3/3 runが17/17 pass）だった（`post/paired-combined-cold-legacy.json`）。単発baselineは環境 driftのある参考値とし、hit値だけで改善とは判断していない。

Windowsのcold single中央値はdiagnostics 0.977秒・path 1.054秒・workload 3.043秒で、いずれもcompile 1回・全pass。target別のpaired差（cold shared − 従来emulation）の中央値はdiagnostics +0.206秒（mean +0.134秒、3回中2回が正）、path +0.030秒、workload -0.370秒だった（`post/paired-cold-legacy.json`）。したがって最短targetにはcache validationとACL処理による0.2秒級までのoverheadが残る一方、hit時はcompile 0回となり、combined coldでは確実に短縮される。

Linuxのdirect rustc中央値は0.262秒。Nodeを有効にした最終測定ではcombined hit中央値5.797秒・compile 0回・19/19、combined cold中央値6.043秒・compile 1回・19/19。採否の主 evidence はWindowsと同じ交互paired比較とし、test binaryのcompileを測定前に済ませた最終runでは、従来方式emulation（4 consumer分のdirect rustcを直列実行後に同じcombinedをwarm cacheで実行）中央値6.892秒・compile 4回に対し、cold shared中央値6.215秒・compile 1回で、差の中央値は-0.588秒（約9%短縮、3/3 runが19/19 pass）だった（`linux-evidence/post/paired-combined-cold-legacy.json`）。cold single中央値はdiagnostics 0.505秒・path 0.614秒・workload 5.931秒・self 0.495秒で、いずれもcompile 1回・全pass、hit single中央値は0.193秒・0.292秒・5.425秒・0.172秒・compile 0回だった（`linux-evidence/post/aggregate*.json`）。

共有管理の複雑さは小さくないが、production側の変更は`fspriv`のtrust検証に必要な限定APIとmacOS extended ACLのfail-closed検証に留まり、cache運用自体はtest helperとfocused targetに閉じている。並列初回build、partial/corrupt entry、identity変更、compile failure、read-only/tamper copyを検査でき、Windowsではcold sharedが従来方式より約1.1秒、Linuxでも実測約0.6秒短縮し、fixture rustc起動数がWindows 3→1・Linux 4→1へ減った。single-target coldには短いtargetで0.02–0.2秒級のoverheadが残るが、hit運用でcompileが消え、combinedの短縮と重複ビルド削減が上回るため、現時点では複雑さに見合うと判断して採用する。将来cache信頼境界やWindows ACL検査の保守負荷が増える場合は、consumerをtarget内ビルドへ戻せる境界を維持する。

**レビュー修正追記（2026-12-12）:** 既存cache rootの権限は変更せず、write-restricted ancestryとLinux noexecを検査して不合格rootは次候補またはprivate fallbackへ進める。cache keyを作ったsource bytesをstagingへsnapshotしてcompileし、invalidなcache-owned final entryはlock下で退避・置換publishする。link/reparseやnon-directoryは実行せず退避もしない。unpublished stagingとstandalone fallbackはfixture所有者のRAII/atexit cleanupで後始末し、compile failureは残りrootとprivate fallbackを試したうえでcompiler診断を連結して失敗させる。修正後は`open_path_fixture_cache`がWindows 8/8・Linux 12/12、両OSのclippy、macOS・Linux musl向けcheck、override rootを含むcompile-failure注入、fallback fixtureを実行するconsumer probeまで確認済み。

**追加レビュー修正（2026-12-12）:** standalone fallbackの親候補はwrite制限に加えてexecutable mountも候補ごとに検査し、不合格ならそのchildを削除して次候補へ進める。cache rootのcompile診断がある状態でfallback自体も失敗した場合は、fallback errorを落とさずcompiler診断と併せて`CompileFailed`で失敗させる。Unix cleanupではregular fileのmodeを変更せず、directoryについては所有関係を確認したうえで必要時のみ開放する。process内lookupは成功したvalidation結果をmemoizeせず、fixture identityだけを保持して毎回artifactを再検証・repairし、private fixtureも再検証済みのものだけをprocess寿命のcleanup owner付きで再利用する。retained private fixtureはcache root処理へ進む前に再検証して再利用し、同じprocess内での重複compileを防ぐ。cache corruption後のprocess内repair、retained stagingのcompile無し再利用、private fallbackの再利用と終了時cleanup、noexec親候補の跳过、fake rustcによる診断保持のregression testを加え、`open_path_fixture_cache`はWindows 12/12・Linux 17/17で確認した。noexec親候補testのreplacement homeはexecutable mount対応allocatorで確保する。

**macOSレビュー修正（2026-12-13）:** macOSのextended ACL見落としに対し、`src/fspriv/macacl.rs`へDarwin ACL/membership APIの最小限のFFIを閉じ込めた。`libc` crateは`acl_get_file`系と`mbr_uid_to_uuid`をexportせず、`exacl`は依存追加に加えてtrust判定に必要なcanonical user UUIDをpublicに提供しないため、platform module内の小さいbindingとした。ACL読取、entry/permset/qualifier解釈の失敗、未対応tagをfail-closedとし、未知のpermission bitはwrite/control側へ倒し、deny entryは権限拡大とみなさない。ACLなしの判別はDarwinが実務上返す`ENOENT`と対象pathの存在確認に依存するため、この点はmacOS runtime検証で確認する。write/add/append/delete/delete-child/attribute/security/owner変更系をwrite/controlとして扱い、inheritance flag付きでも保守的に不合格とする。directory、ancestry、trusted sourceではeuidまたはrootのuser entryのみtrustedとし、groupや解決不能なtrusteeへのwrite/control allowは拒否する。cache出力fileについてはowner向けを含むすべてのwrite/control allow ACEをread-only違反としてrepair対象にする。新規owner-private directoryに継承されたuntrusted grantが残る場合はACLを書き換えずfail-closedで拒否し、通常のcache選択では次候補またはprivate fallbackへ進める。`validate_executable_mount`はmacOSで`statfs`の`MNT_NOEXEC`を見るようにした。`chmod +a`によるcache root/ancestor/output file/inherit-only ACLとdeny-only ACEの5 regression testを追加し、未使用の`ensure_open_path_fixture`を削除した。test専用に必要なWindows/macOSの低level validation公開は`#[doc(hidden)]`のinternal test facadeとし、通常APIとは区別する。この追記時点の確認済みcountはWindowsの`open_path_fixture_cache` 18/18であり、macOS向け5件は`x86_64-apple-darwin` cross compileで確認したがmacOS runtimeでは未実行である。Linuxの`open_path_fixture_cache` test数は前記17件から変わらない。

**レビュー修正（2026-12-14）:** macOS実機レビューでowner-only境界の残存欠陥が判明したため修正した。Darwinのallow ACEはmode bitsに先行してアクセスを拡大するため、mode 0700でもread/list/search系grantが残るとsession credentialの機密性が静かに破られ、`restrict_owner_only`はそれを`Ok`で通していた（実機でmode 000+`allow read`のread成功、inheritable read ACEのchild継承と`Ok`を再現確認）。`macacl`のentry判定をpermission maskで一般化し、`restrict_owner_only`はuntrusted trusteeへのwrite/controlだけでなくあらゆるobject access grant（`ACL_SYNCHRONIZE`を除く全bit、未知bitはfail-closed、deny entryは拡大とみなさない）を拒否するようにした。direct／inherited read grantの拒否とdeny-only許容・write継続拒否を`fspriv` unit test 3件で、inherited read ACE下のcache新規作成が拒否かつcleanupされることを`open_path_fixture_cache`の新規legで固定した。あわせてmacOS hostのclippy gateを止めていた差分外の既存lint 2件（`estimate_discovery_sbpl_bytes`の`too_many_arguments`、`macos_sandbox`の`collapsible_if`）を解消した。macOS aarch64 runtimeでの確認: `cargo fmt --all -- --check` pass、`cargo clippy --locked --all-targets -- -D warnings` pass、lib 2,875/2,875、`open_path_fixture_cache` 27/27、`path_resolution_e2e` 4/4・`diagnostics_e2e` 4/4・`workload_hash_e2e` 7/7。これで前記のmacOS向けACL legsはcross compileではなくmacOS runtimeでも検証済みである。

**レビュー修正（2026-12-14, cache境界・診断）:** Windowsのcache rootはUNC／device-namespace spellingを作成・利用前に拒否し、canonical化後がnetwork shareへ解決される経路も受け入れない。direct UNC、`\\?\UNC`、forward-slash UNC、verbatim device pathのregression testを追加した。Windowsのowner-private directory作成は`fspriv::create_owner_private_dir`へ集約し、`CreateDirectoryW`へ`SE_DACL_PROTECTED`付きowner+SYSTEM DACLを渡してinherit-only ACEが初期DACLへ混入するcreate-then-restrict raceを閉じた。unit testでは親のinherit-only Everyone full-control ACEがraw creation直後のchild DACLへ入らないことを確認し、cache側でも同じ親ACL下でentryを構築できることを固定した。cache root失敗とprivate fallback失敗が重なった場合は、compile failureとcache availability failureの分類を保ちながら両方の診断を最終errorへ残す。Linux noexec legsは`/run/lock`への`statvfs(ST_NOEXEC)`で実効mount flagを見て、host依存の不成立時は`MCP_WRIT_REQUIRE_E2E_TESTS=1`で失敗するskip gateへ統一した。Windowsでの確認: `cargo fmt --all -- --check` pass、`cargo clippy --locked --all-targets -- -D warnings` pass、lib 2,863 pass・2 ignored、`open_path_fixture_cache` 21/21、`path_resolution_e2e` 6/6、`workload_hash_e2e` 6/6、`diagnostics_e2e` 3/3、`environment_e2e` 7/7、`self_test` 2/2、`docs_check` 13/13、`module_layering` 16/16。`x86_64-unknown-linux-gnu`向け`cargo clippy --locked --target x86_64-unknown-linux-gnu --test open_path_fixture_cache -- -D warnings`と、`x86_64-apple-darwin`向け`cargo check --locked --target x86_64-apple-darwin --test open_path_fixture_cache`もpass。WSL2 Ubuntu（kernel 6.18.58.1）では、既定`cc`のzig wrapperが壊れていたため検証用に`/usr/bin/gcc`への一時shimをPATH先頭へ置いて`open_path_fixture_cache`のnoexec legs 3/3を確認し、shimとtarget dirは検証後に削除した。なお、この段階ではWindowsのname-based security APIが長いpathを扱えない既存制限がfail-closedのまま残っていた。検証中は深いtest rootで`GetNamedSecurityInfoW`が`0x8007007B`を返すことを確認し、security metadataをpathではなくhandleへ結び付ける設計変更は本修正の範囲外としたが、直後の追加修正で解消した。

**追加レビュー修正（2026-12-14, Windows長パスsecurity metadata）:** Windowsのowner/DACL検証とowner-only DACL置換をname-based security APIからhandle-based APIへ移した。security metadata openは`READ_CONTROL`または`WRITE_DAC`だけを要求し、`FILE_FLAG_BACKUP_SEMANTICS`でfile/directory双方をopenしたうえで`GetSecurityInfo`/`SetSecurityInfo`を使う。長いplain spellingは`GetFullPathNameW`で通常のWin32 lexical normalizationを適用してから`\\?\`／`\\?\UNC\`へ変換し、既にverbatimなspellingは変えない。`CreateDirectoryW`へ渡す作成pathも同じ変換を使うため、creation-time protected DACLはMAX_PATHを超えるdirectoryでも維持される。`require_trusted_source_file`は既にopenしているfile handleのDACLを見るようにした。DACL置換はfinal link/reparseをfollowしないopenへ切り替え、query側のfollow-target semanticsは変えずにmutationだけをobject-localへ寄せた。missing componentは引き続き`ErrorKind::NotFound`を返し、ancestor walkのskip契約を維持する。regression testでは、親のinherit-only Everyone grantを受けた260文字超のdirectory/fileでuntrusted write grantを検出し、plain/verbatim両spellingでowner/DACL queryと`restrict_owner_only`が成功すること、deep childのatomic creationでinheritanceが入らないこと、`FindFirstFileW`によるon-disk component名解決がplain long pathでも動くこと、security queryがfinal junctionのtarget DACLを読む一方でDACL置換がjunctionを拒否してtargetを書き換えないことを固定した。`open_path_fixture_cache`にはMAX_PATH超cache rootのend-to-end regressionを追加した。なお、MSVC `link.exe`はMAX_PATHを大きく超える`/OUT`をverbatim spellingでも開けず、実rustc compileは深いcache rootでLNK1104となり得る。これはsecurity metadataとは独立したtoolchain制限なので、cache regressionはsecurity validationと公開後のcache利用を分離するsynthetic artifactで固定している。Windowsでの確認: `cargo fmt --all -- --check` pass、`cargo clippy --locked --all-targets -- -D warnings` pass、lib 2,866 pass・2 ignored、`open_path_fixture_cache` 22/22、`path_resolution_e2e` 6/6、`workload_hash_e2e` 6/6、`diagnostics_e2e` 3/3、`environment_e2e` 7/7、`self_test` 2/2、`docs_check` 13/13、`module_layering` 16/16、`capability_matrix` 6/6、`manifest_fixtures` 8/8、`common_kdl` 9/9。fuzz packageの`cargo clippy --locked --all-targets --manifest-path fuzz/Cargo.toml -- -D warnings`、警告をerrorにした`cargo doc --locked --no-deps`、`cargo test --locked --lib --bins --no-fail-fast --features fuzzing`（lib 2,870 pass・2 ignored、bin 1 pass）もpass。`x86_64-unknown-linux-gnu`向け`cargo clippy --locked --target x86_64-unknown-linux-gnu --test open_path_fixture_cache -- -D warnings`と、`x86_64-apple-darwin`向け`cargo check --locked --target x86_64-apple-darwin --test open_path_fixture_cache`もpass。

**戻し方:** 呼出側を従来のtarget内ビルドへ戻せる境界にする。戻す場合もRF-T02に従うコンパイル失敗の判定は維持する。run外のcacheを一括削除しない。

<a id="rf-t05a"></a>

### RF-T05a Linux専用テストのWindows実行0件を整理

**目的・依存:** RF-T00後、他のテスト移動と独立して進められる。0件になる呼出しを除き、OSごとの実行責任を明示する。

**現状・主な変更先:** [go-runtime.yml](../.github/workflows/go-runtime.yml)の「Test policy and syscall contracts」は両OSで2つのCargoコマンドを実行する。[seccomp_impl/tests.rs](../src/warden/seccomp_impl/tests.rs)の`go_runtime_syscalls_are_mapped_but_not_implicitly_allowed`はLinux専用moduleにあり、Windowsでは登録されない。[test matrix](test-matrix.md)のCoverage notesはこのlib testに触れている。

**タスク**

- [x] 共通の`go_runtime_policy`とLinux専用のlib testを別stepへ分け、後者にLinuxの実行条件を付ける。共通step全体をLinux専用にしない。test matrixのCoverage notesに、このlib testをLinuxだけで実行することを反映する。 → `go-runtime.yml`でOS条件なしの`Test policy contract`が`cargo test --locked --test go_runtime_policy`だけを実行し、`Test Linux syscall contract`だけへ`if: runner.os == 'Linux'`とlib filterを分けた。test matrixのCoverage notesには、同lib testがLinux-only seccomp moduleにありWindows legでは呼ばないことを記載した
- [x] Linuxではlib filterが該当1件を実行すること、Windowsでは該当stepだけが対象外となることを確認する。filterのtypoによる0件を見逃さない。 → WSL2 Ubuntu（kernel 6.18.58.1、rustc/cargo 1.99.0）でexact filterが`warden::seccomp_impl::tests::go_runtime_syscalls_are_mapped_but_not_implicitly_allowed`の1件だけを実行し、1 passed・0 failed・3,034 filtered outだった。Windowsでは同filterの診断実行が0 passed・2,868 filtered outであることを確認したが成功件数へ加えず、現行YAMLでは`Test Linux syscall contract`だけにLinux条件があり共通stepへ条件がないことを静的検査した。`actionlint .github/workflows/go-runtime.yml`はrc=0
- [x] 両OSの`go_runtime_policy`、Go fixture自身のtest／vet／build、直接実行とsandbox経由のprobe、対応protocolごとの比較、失敗時artifactを保持する。 → WindowsとWSL2 Ubuntuの双方で`go_runtime_policy` 7/7、Go 1.25.4 fixtureの`test`／`vet`／`build`、protocol 2025-11-25と2026-07-28それぞれのdirect・guarded probeがpass。guarded probeでは`result.json`・`checks.log`・`stderr.log`・`policy.kdl`・`audit.jsonl`を確認し、不存在guardによる制御失敗でも`result.json`等が残ることを両OSで確認した。Linuxのguarded probeでは`policy.kdl`にlifetime-boundary waiverがなく、runtime情報はseccomp=2・noNewPrivs=1だった。Linux検証時のcgroup delegationはworkflowと同じ`o+w`を一時適用し、終了後に`/sys/fs/cgroup` mode 0755・`cgroup.procs` mode 0644へ戻した
- [x] workflowの単独実行とreleaseからの呼出しで、失敗の伝播と必要な証跡が残ることを確認する。テストを実行しなかったWindows stepを成功件数へ加算しない。 → 現行YAMLの静的検査で`workflow_dispatch`・`workflow_call`、releaseからの`uses: ./.github/workflows/go-runtime.yml`、後続build jobの`needs`、artifact stepの`if: always()`を確認した。既存Actions実行では、manual failure run 41670063727／39701131142で`Compare direct and sandboxed execution`失敗後に`Save probe results even on failure`が成功し、release run 38597277953／37604876208ではgo-runtime失敗時にbuild／packageがskippedとなり同artifact stepが成功していた。これらは今回のstep分割で変更していない呼出し・artifact配線の証拠であり、Windowsで実行しないlib stepは成功件数へ加算していない

**既存コマンド**

```text
cargo test --locked --test go_runtime_policy
cargo test --locked --lib go_runtime_syscalls_are_mapped_but_not_implicitly_allowed
```

後者はLinuxで実行する。Go fixtureの実コマンドはworkflowの現行定義を用い、shell、実行file suffix、環境設定を保持する。

**検証・完了条件:** Linuxの対象lib testと両OSのGo契約・実動作が実行済み。Windowsの0件呼出しだけが無くなり、必要な検証が減っていない。

**RF-T05a実行記録（2026-12-14）:** 証跡は`.local/refactoring/RF-T05a/run-20261214-01/`。実装変更は`go-runtime.yml`のstep分割とtest matrixのCoverage notesに限定し、この実行記録だけを本guideへ追加した。Windows runtime summaryとLinux runtime summaryはいずれも全check passで、Windowsでは`go_runtime_policy` 7/7・lib filter診断0件（成功数へ非加算）・Go fixture test/vet/build・2 protocol×direct/guarded probe・制御失敗artifactを確認し、Linuxでは`go_runtime_policy` 7/7・lib filter 1/1・同じGo fixtureとprobe群を確認した。`static-summary.json`はstep分割、trigger、release呼出し、artifact設定の17項目中17項目pass、`actionlint` rc=0、`docs_check` 13/13、`git diff --check` rc=0。GitHub evidenceは`gh-go-runtime-failure-41670063727-jobs.json`、`gh-go-runtime-failure-39701131142-jobs.json`、`gh-release-38597277953-jobs.json`、`gh-release-37604876208-jobs.json`に保存した。変更後YAMLそのもののActions実行は未pushのため行っていない。単独実行とrelease呼出しの確認は、今回変更していないtrigger・reusable workflow・artifact upload・release `needs`配線について、現行YAMLの静的検査と既存Actions実行記録の対応付けである。

**戻し方:** step分割だけを戻せる変更にする。0件だった呼出しの復活は検証増加と数えない。

<a id="rf-t05b"></a>

### RF-T05b CI重複実行の統合（実行責任を確定してから採用）

**目的・依存:** RF-T01〜RF-T03後のtarget構成を基準にする。同じ条件の検証をまとめ、独立実行時の保証を維持する。単にreusable workflow化して二つのworkflowから毎回呼ぶだけでは時間削減にならない。

**現状・主な変更先:** [ci.yml](../.github/workflows/ci.yml)と[linux-tests.yml](../.github/workflows/linux-tests.yml)は、fuzzing feature付きlib／binsと26 integration targetの実行が重なる。両者のtriggerは`workflow_dispatch`・`workflow_call`・同じcronの週次`schedule`で、PRでは起動しない。PRで起動するのは[pr-checks.yml](../.github/workflows/pr-checks.yml)だけである。Releaseは`ci.yml`を呼び、`linux-tests.yml`は呼ばない。`linux-tests.yml`はリリース対象commitに対して手動dispatchする運用である。実際に重複するのは、週次scheduleと、同じcommitに両方を実行した場合である。fuzz packageのclippyは`ci.yml`と`pr-checks.yml`にあり、`linux-tests.yml`にはない。Linux testsにはAArch64と、x86-64専用の`linux_mechanism_e2e`もある。関連する[platform-tests.yml](../.github/workflows/platform-tests.yml)、[test matrix](test-matrix.md)、[releasing.md](releasing.md)も実行責任の確認対象に含める。

**タスク**

- [x] workflowのtrigger、呼出元、対象SHA、runner／architecture、Rust版、features、ゲート、target一覧、前提設定、artifact、required status、release依存を表にする。重複して見えても条件が違う組を別に扱う。RF-T01・RF-T03で新設・改名したtargetを反映する。 → [test matrix](test-matrix.md)へRF-T05b ownership表を追加し、CI=`ubuntu-latest` x86-64、Linux tests=`ubuntu-24.04-arm` AArch64、Rust 1.99.0、`--features fuzzing`のlib／bins、`MCP_WRIT_REQUIRE_E2E_TESTS=1`、host setup、artifact有無、required status、release依存を比較した。共有target inventoryはRF-T03後の27件で一致させ、`linux_mechanism_e2e`だけをCI側追加、AArch64側追加なしと記録した
- [x] 同じworkflow実行内で共通jobへ集約できる範囲を先に確定する。scheduleの重複を統合する場合も検証頻度と必要な環境を維持する。無関係なworkflowの起動条件を変更しない。 → reusable workflow化や他workflow証跡参照ではなく、実行責任をarchitectureで分ける設計を採用した。CIがhosted x86-64 Linuxと`linux_mechanism_e2e`を所有し、Linux testsはreal AArch64専用となった。両workflowの週次cron`17 3 * * 1`と`workflow_dispatch`／`workflow_call`は維持し、PR checks、Platform tests、Go runtime、Releaseのtriggerは変更していない
- [x] 別workflowの証跡を再利用する設計を選ぶ場合は、不変の対象SHA、OS／architecture、必要なrunner条件、toolchain、features、ゲート、test inventory、信頼できる実行由来を照合する。branch名だけ、最新成功jobだけ、artifactの存在だけで完了としない。 → 証跡再利用設計は採用しなかった。test matrixにはcross-workflow evidenceを参照しないこと、したがって証跡照合やfallback経路を持たないことを明記し、各workflowが自身のhead SHAで所有するcheckを実行する形にした
- [x] 証跡の欠落、失敗、skip、cancel、別SHA、設定不一致では必要な検証を実行するfallbackを用意する。既存の失敗証跡は保持し、再実行のgreenで失敗を黙って隠さない。判定できない状態を成功へ変換しない。 → cross-workflow evidenceを使わないため、証跡参照のfallbackは発生しない設計とした。missing／failed／skipped／cancelled／別SHA／設定不一致はいずれも検証済み扱いにせず、standalone dispatchは自身の所有checkを実行する。runner arch不一致はCI／Linux tests双方の無条件assertでfail closedとなり、release preflightのexact-SHA確認と既存失敗履歴は変更していない
- [x] 単独manual dispatchでは他workflowの偶然の先行実行に依存せず、自身で必要な検証を完結させる。required status名を変更する必要がある場合は、参照側・release依存を対応付け、旧checkを消すだけで受け入れを迂回しない。`ci.yml`と`pr-checks.yml`はjob名が同じ`Test (Linux)`なので、名前で照合する場合はworkflowも併せて特定する。 → 両workflowのmanual dispatchを残し、CIはx86-64の27共有target＋`linux_mechanism_e2e`、Linux testsはAArch64の27共有targetを単独で実行する。CI job名`Test (Linux)`とLinux testsの`Test (ubuntu-24.04-arm)`は維持した。退役した`Test (ubuntu-latest)`はGitHub APIでbranch protection 404・rulesets空を確認済みでrequired statusではなく、forkで必要な場合はCI x86-64 checkへ向ける注意をtest matrixへ記載した
- [x] Linux AArch64、x86-64のnamespaced機構、`ci.yml`のfuzz package clippy、各OS固有のdocs／path検査、Go実動作、releaseの既存検証を維持する。`docs_check`や`capability_matrix`等を名前だけでhost非依存と判断して全OSから除かない。 → Linux testsにはAArch64 runner、userns／noexec／cgroup setup、fmt／clippy／doc／unit／doc testsと27共有targetを残した。CIにはfuzz package clippyを残し、`modprobe tun`＋`/dev/net/tun`確認＋`linux_mechanism_e2e`を追加した。`docs_check`と`capability_matrix`はCI x86-64 legとLinux tests AArch64 legの両方に残し、Platform tests・Go runtime・Release呼出しは未変更である
- [x] 週次schedule、Releaseからの`workflow_call`、単独dispatch、証跡欠落・前段失敗の4経路を確認する。PR経路の確認は`pr-checks.yml`の対象を変更した場合に行う。cancel／設定不一致の判定も確認し、必要なjobが実行され、失敗が呼出側へ伝播し、artifactが保存されることを示す。 → `verify_static.py`の61項目中61項目で、両workflowのdispatch／call／週次cron、PR trigger不在、Releaseの`verify`とdownstream `needs`、PR checks／Platform tests／Go runtimeの既存配線を確認した。現行base SHA `ec5f171`では変更前workflowのmanual dispatch run 49287950320（CI）と49287955692（Linux tests）が両方successで、standalone dispatch経路を同SHAで確認した。既存Actions証跡ではrelease成功run 43042297316で`verify / Test (Linux)`成功後にbuild／packageが実行され、run 38666873280ではverify失敗でbuild／packageがskipped、run 39707924983ではPlatform／Container失敗で同様にskipped、cancelled run 43034152235ではpackageがskippedだった。CI／Linux testsはartifactを持たず、Go runtimeのprobe artifact `if: always()`は未変更。移行commit `af22c2837f57ce47ced6119aebddd6d38ba2f972` と除去commit `5d33f137e1f6a139a1bc3a82001474661946b9c0` の両方でCI／Linux tests dispatchがsuccessとなり、最終YAMLのstandalone dispatch経路も同SHAで確認した
- [x] 新しい実行経路の証跡が揃ってから旧jobを除去する。M8でjobの合計実行時間と全体完了時間を分けて比較し、runner差・queue待ち・cache条件を記録する。 → 移行commit `af22c2837f57ce47ced6119aebddd6d38ba2f972` ではCI run 49308726700が同SHA・successで、x86-64 runner assert・TUN prerequisite・`linux_mechanism_e2e`（14 passed／0 failed）が成功し、Linux tests run 49308734316でもlegacy x86-64 legとAArch64 legがsuccessだった。この証跡後、除去commit `5d33f137e1f6a139a1bc3a82001474661946b9c0` でCI run 49319016583とLinux tests run 49319023529を同SHA・successで取得し、CIの`linux_mechanism_e2e`は14 passed／0 failed、Linux testsは`Test (ubuntu-24.04-arm)`だけでlegacy x86-64 jobとx86-only stepsがないことを確認した。M8実測ではjob合計がbaseline 791秒からfinal 474秒へ317秒（40.08%）減少し、transition 782秒からは308秒減少した。wall-clockはCI 307→213秒、Linux tests 274→273秒で、Linux testsはAArch64 legがcritical pathのためほぼ変わらない。runner差・queue待ち・cache条件は`m8-final-summary.json`に記録した。測定対象は`5d33f137e1f6a139a1bc3a82001474661946b9c0`で、この証跡記録更新は後続の別変更である

**検証・完了条件:** 同じSHAに対し必要な保証集合が少なくとも一度実行され、未実行・不明・失敗がgreenへ変わらない。手動実行とreleaseの実行責任が維持され、時間削減を実測できる。参照結果の照合が複雑になりすぎる場合は、共通jobへの集約範囲を縮めるか採用を保留する。

**RF-T05b実装・検証記録（2026-12-14）:** 証跡は`.local/refactoring/RF-T05b/run-20261214-01/`。実装変更は`ci.yml`、`linux-tests.yml`、開発者／利用者／release／validation docs、test matrix、およびこの実行記録に限定した。CIはhosted x86-64 Linuxを所有して`modprobe tun`・`/dev/net/tun`確認・`linux_mechanism_e2e`を追加した。レビュー指摘に従い、移行commit `af22c2837f57ce47ced6119aebddd6d38ba2f972` ではLinux testsのlegacy x86-64 legを保持して新経路のhosted証跡を取得し、その成功後のcommit `5d33f137e1f6a139a1bc3a82001474661946b9c0` では`ubuntu-24.04-arm`だけのmatrixへ縮小してx86-onlyのTUN／namespaced stepsを除去した。両workflowにrunner OS／architecture assertを追加し、共有integration inventoryは27件で一致させた。`verify_static.py`は61項目中61項目pass、`actionlint`（編集対象と他のhosted workflows、`vm-tests.yml`を除く）はrc=0、`cargo test --locked --test docs_check`は13/13 pass、`git diff --check`はrc=0だった。WSL2 Ubuntu x86-64（kernel 6.18.58.1、rustc/cargo 1.99.0）ではworkflow相当のcgroup delegation・userns probe・`/dev/net/tun`確認の下で`MCP_WRIT_REQUIRE_E2E_TESTS=1 cargo test --locked --test linux_mechanism_e2e -- --nocapture`が14 passed／0 failed（5.79秒）だった。host-owned global/ULA IPv6がないためtarget内のexternal-v6 legだけは既存仕様どおり環境依存skipを出力したが、target自体はrequired gate下で失敗なく完了した。cgroup権限は検証後に`/sys/fs/cgroup` 0755・`cgroup.procs` 0644へ戻した。既存Actions証跡では、release成功run 43042297316で`verify / Test (Linux)`成功後にbuild／packageが実行され、run 38666873280ではverify失敗でbuild／packageがskipped、run 39707924983ではPlatform／Container失敗でbuild／packageがskipped、cancelled run 43034152235ではpackageがskippedだった。branch protection APIは404（未保護）、rulesets APIは空配列だった。M8 baselineは`m8-summary.json`に保存した。現行base SHA `ec5f171`で変更前workflowをmanual dispatchしたrun 49287950320／49287955692は両方successで、job合計は791秒、CI jobは302秒、Linux tests x86-64重複jobは222秒、AArch64 jobは267秒、namespaced stepは7秒だった。移動後の単純推定job合計は576秒（215秒削減）である。全体完了時間はCI 307秒・Linux tests 274秒で、単純推定ではCI 314秒・Linux tests 274秒となる。つまりこのrunではx86-64 jobがAArch64 jobより先に終わるため、job合計は減ってもLinux testsのwall-clock完了は短縮しない。queue待ちはCI 5秒、Linux x86-64 4秒、AArch64 7秒だった。cache条件はCI x86-64・Linux tests x86-64・AArch64のいずれもrestore-keyのpartial hit（exact key miss）だった。save時はLinux tests x86-64が新しいx86-64 cacheをuploadし、後続のCIは同じkeyのreserve競合でcache saveできなかった。重複x86-64 jobがcache競合も作ることを確認した。過去の同SHA manual pair `50f0389`では推定292秒削減、同SHA weekly pair `186dc18`では推定265秒削減で、cache条件はそれぞれno cache found、およびCI exact hit／Linux x86-64 partial hit／AArch64 no cache foundだった。runner差とcache条件で削減量が変わることを確認した。これらはpost-change実測ではない。移行commit `af22c2837f57ce47ced6119aebddd6d38ba2f972` ではCI run 49308726700とLinux tests run 49308734316を同SHAでdispatchし、両方successだった。CIでは`Test (Linux)`のx86-64 runner assert・TUN prerequisite・`linux_mechanism_e2e`が成功し、同targetは14 passed／0 failed（5.91秒）だった。Linux testsではlegacy x86-64 legの同targetも14 passed／0 failed（5.89秒）で、AArch64 legもsuccessだった。移行形のjob実行時間合計は782秒だが、旧x86-64 legを残した重複構成の測定なので最終削減量ではない。cacheはCI／legacy x86-64が`v0-rust-test-Linux-x64-047e4e37-370b24dd`、AArch64が`v0-rust-test-Linux-arm64-2a6732e2-370b24dd`をfull match restoreし、save競合は出なかった。この証跡で旧leg除去の前提を確認した。除去commit `5d33f137e1f6a139a1bc3a82001474661946b9c0` ではCI run 49319016583とLinux tests run 49319023529を同SHAでdispatchし、両方successだった。CIではx86-64 runner assert・TUN prerequisite・`linux_mechanism_e2e`が成功し、同targetは14 passed／0 failed（5.64秒）だった。Linux testsは`Test (ubuntu-24.04-arm)`だけで、legacy `Test (ubuntu-latest)` jobがなく、AArch64 runner assertとIntegration testsが成功し、x86-only TUN／namespaced stepsはjob内に存在しなかった。post-removalのjob実行時間合計は474秒で、baseline 791秒から317秒（40.08%）減少し、移行形782秒からは308秒減少した。baselineの単純推定576秒より102秒短いが、baselineはpartial cache hitとsave競合だったのに対し、finalではCI x86-64が`v0-rust-test-Linux-x64-047e4e37-370b24dd`、AArch64が`v0-rust-test-Linux-arm64-2a6732e2-370b24dd`をfull match restoreし、save競合もなかったため、runner差とcache条件を差し引いて解釈する。wall-clockはCI 307→213秒、Linux tests 274→273秒で、Linux testsはAArch64 jobがcritical pathのためjob合計ほど短縮しなかった。finalのqueue待ちはCI 4秒・AArch64 6秒で、runnerはCI `GitHub Actions 1000001786`（`ubuntu-latest`）、AArch64 `GitHub Actions 1000001787`（`ubuntu-24.04-arm`）だった。詳細は`post-removal-evidence-summary.json`と`m8-final-summary.json`に保存した。測定対象commitは`5d33f137e1f6a139a1bc3a82001474661946b9c0`であり、この証跡記録更新は測定対象とは別の後続変更である。これで「新しい実行経路の証跡が揃ってから旧jobを除去する」とM8実測の最終証跡は完了した。

**戻し方:** CI統合を戻す場合は旧job・呼出元・required status・artifactを一組で復元する。証跡参照が機能しないときは検証を実行する経路へ戻す。RF-T01・RF-T03のtarget名とRF-T02の失敗判定は現在の構成に合わせて維持する。

<a id="rf-t06"></a>

### RF-T06 launch失敗段階のfault-injection検証

**目的・依存:** RF09の段階表で、自然発生させる安全な手段がなくレビュー確認に留まった失敗箇所を、制御された故障注入で実行検証する。RF09完了後に実施する。製品の外部契約は変えない。

**現状・主な変更先:** RF09で`Launched::abort`と`FailCtx`に集約した失敗経路のうち、post-launch `--report`書込失敗は実probeで検証済みである。`runtime::launch::tests::into_report_reaps_the_take_io_child`は`TakeIo` errorを直接構成して`into_report`を呼ぶprobeであり、既に起動した子とdescendantの回収だけを証拠にする。`take_io`自体からcallerを経る失敗経路はstdio取得失敗の自然誘発手段がないため、auditor relay起動失敗と同じくRF-T06の注入probe対象とする。対象は[runtime/launch.rs](../src/runtime/launch.rs)の`into_session`周辺と、それを使う`tests`／probe fixture。

**タスク**

- [x] auditor起動失敗・stdio取得失敗を、`#[cfg(test)]`等のテスト専用ビルド経路にある注入点で確実に誘発する方法を決める。auditor relay注入はrelayの**最初のpoll**でエラーを返し、その結果を通常のshutdown consumer（`wait_for_shutdown`／report finalize経路）で観測する。テストだけ`into_session`を早期returnして既存エラー経路の実行証拠とみなさない。起動acknowledgment失敗を必須にする場合は、現在の`Auditor::run` task経路が提供しないことを明示し、別のbehavior changeとして仕様化する。環境変数・フラグ等で本番経路の注入を有効化する手段は設けない。probeにrunnerバイナリが必要なら、注入点を含む専用のテスト用runnerを別途用意し、製品runnerは使わない。
- [x] 誘発した各失敗について、既に起動した子が成功状態で残らないこと、reportが`failed`+該当stageを記録すること、pin・ACL・子孫・一時物の回収が二重実行されないことを旧新で比較する。
- [x] `TakeIo`／`into_report`系の既存検証と合わせ、段階表の全失敗行が「実probe」または「注入probe」で検証済みとなる対応表を残す。注入に依存しない段階は自然誘発のままにする。
- [x] 注入点がOFFの通常経路の外部結果（exit・audit列・report）が注入導入前と一致することを確認する。

**実施記録（2026-12-15）:**

- 注入は`src/runtime/launch/session.rs`の`#[cfg(test)]`限定one-shot atomicに置き、stdio取得失敗はspawn後の`take_io`結果だけを置き換え、auditor失敗はrelay taskの最初のpollで返した。probeは`run_in_isolated_test_process`で隔離し、製品runner・製品binary向けの有効化手段は作らなかった。製品binaryに注入文字列がないことも確認した。
- `tests/fixtures/blocking_descendant_workload.rs`はleaderとdescendantを起動するblocking workloadである。Windows x86-64（AppContainer）とWSL2 Ubuntu x86-64（Landlock+seccomp）で、現行版とRF09親版`7e258dd`の2注入probeがともに2/2成功、`into_report_reaps_the_take_io_child`も両OSで成功した。いずれも`MCP_WRIT_REQUIRE_E2E_TESTS=1`でskip 0。
- 両probeともreport `failed`・stage detail・exit code 1・単一のaudit列・child/descendant終了・tempdir回収を検証した。Windowsではpin保持/解放のrename probe、DACLの実行前後一致、AppContainer profile非残留を確認し、Linuxではprobe前後の`mcp-writ-*` cgroupが0件→0件だった。parentのTakeIoだけはpinをerrorへ運ばない旧所有権形状のためcleanup前pin状態がcurrentと異なり、その差はPR本文へ添付する比較記録に明記する。
- 段階表の対応は次の通り。stdio取得失敗は`injected_take_io_failure_follows_launch_error_cleanup_path`が固定する: report `failed`・detail `failed to capture child process stdin/stdout`・exit code 1・audit列`guard.started,hash.verified,server.error,guard.stopped`・child/descendant終了・pin解放・tempdir回収。auditor relay起動失敗は`injected_auditor_first_poll_failure_is_observed_by_shutdown_reporting`が固定する: 通常のshutdown consumer経路でexit code 1・report `failed`・detail `auditor relay finished first`・audit列`guard.started,hash.verified,session.started,server.connected,server.disconnected,session.ended,guard.stopped`・`server.disconnected`の`reason=auditor_closed`単発・同じ回収検証。残りの失敗段階はRF09の実probe比較（Windows x86-64 17ケース・Linux x86-64 25ケース）のままで、注入に依存しない。`into_report`自体のkill/reapは引き続き`into_report_reaps_the_take_io_child`が全OSで固定する。
- 両probeの実行対象はLinuxとWindowsに限定する。probeはpin解放がdescendant終了の証明に従うことを検証するが、macOSにはkernel enforcingのdescendant lifetime boundaryがなく、unsupported backendのbest-effort sweepではdetailへ`descendant cleanup unconfirmed`が付くのが正直な報告である。macOSで期待を緩めて通してもRF-T06の検証目的（pin・子孫・一時物の回収証明）を満たさないため、macOSではprobeを登録しない。macOSのunsandboxed cleanup経路自体は`into_report_reaps_the_take_io_child`（全OS）と`unsupported_waiver_releases_pin_and_reports_unconfirmed`がカバーする。
- 注入OFFの製品binary A/Bはpinなしdry-runとpin付きAppContainerの2ケースでexit・report・audit列・stdout・stderr・residueが正規化後一致した。一次ログと正規化済み比較表（段階表対応表・注入probe比較・injection-off比較）は§4.1の完了記録要件としてPR本文へ添付する。`.local`はgitignore対象でレビューアから参照できないため、リポジトリ内の参照先にはしない。

**レビュー修正（2026-12-15, macOSゲート・cgroup前提probe・証跡記録）:** macOS実機レビューで`injected_take_io_failure_follows_launch_error_cleanup_path`が確定的に失敗することが判明した。macOSでは`skip_sandbox`付きのunsandboxed起動となるためcleanupはbackend証明を持たず、pin保持時の正直な報告である`child cleanup kill_unconfirmed; descendant cleanup unconfirmed` suffixがdetailへ付き、厳密一致の期待と矛盾していた。probeを`any(target_os = "linux", windows)`へnarrowし、macOS固有の`skip_sandbox`分岐を除去し、probe専用となったテストentry point（`arm_launch_fault_injection`・`launch_failed_shutdown_for_test`・`wait_for_session_shutdown_code_for_test`）も同じplatform gateへ揃えた。あわせてLinux前提probeが`cgroup.procs`のwrite open成功だけを見ていた欠陥を修正した。cgroup v2のmigration許可はwrite(2)時にpid・opener credential・共通祖先へのwrite権から判定されるため、open可能でもmigrationは拒否され得る。`tests/common/binaries.rs`のintegration側probeと同じ形状で、throwaway childをspawnしてそのpidを実際に書き込み、kill+wait後に判定する。さらに完了証跡の参照先がgitignore対象の`.local`だけだった問題を修正し、段階表対応・検証項目・macOS除外理由を本書へinline記録したうえで、一次ログと正規化済み比較表はPR本文添付とした。これらの修正はLinux/Windowsで実行されるprobeの内容を変えないが、記録済みのWindows／WSL2検証は修正前コードに対するものなので、本branchのCI・PR検証で両probeと`MCP_WRIT_REQUIRE_E2E_TESTS=1`のskip 0を再確認する。macOSでの確認: 両probeがlib testへ登録されないこと（`runtime::launch::tests::injected`に一致するtest 0件・2880 filtered）、`into_report_reaps_the_take_io_child` pass、`cargo check --lib --tests`がwarning 0、`cargo fmt --all -- --check` pass、`cargo clippy --locked --lib --tests -- -D warnings` pass、`x86_64-unknown-linux-gnu`／`x86_64-pc-windows-msvc`向けの`cargo clippy --locked --lib --tests --target <triple> -- -D warnings`も両方pass、`MCP_WRIT_REQUIRE_E2E_TESTS=1 cargo test --locked --lib --bins --no-fail-fast --features fuzzing`がlib 2880 passed・0 failed、bin 1 passed、`cargo test --locked --test docs_check` 14/14 pass。

**検証・完了条件:** 段階表の全失敗箇所に実行証拠があり、`MCP_WRIT_REQUIRE_E2E_TESTS=1`下でskipがない。RF09が未検証として記録したauditor relay起動失敗とstdio取得失敗の2件は、本PRで注入probeを実行して記録するまで失敗段階表を完了とみなさない。注入機構自体が無効時に副作用を持たないこと。

**戻し方:** 注入点とprobeを一組で戻せる単位にする。検証用の緩和を製品経路に残さない。

### テスト整理PRの共通終了手順

- [ ] 削除前に保証対応表を更新し、置換が必要なものは新しい検査を先に追加して該当OSで実行する。短い移行期間の二重登録は許容するが、恒久的に残さない。
- [ ] 変更前後の登録一覧を比較し、減った名前と表形式へ移した入力バリエーションを説明する。実行済み、fail、skip、0件、タイムアウトを分け、CI selectorからの到達を確認する。
- [ ] 変更したassertion／probeの故障検出を、代表的な制御入力または使い捨ての検証用差分で確認する。検証用の製品変更は最終差分へ残さない。全suiteの網羅的mutation testingを条件にせず、削除判断に必要な保証に絞る。
- [ ] 影響targetの単独・通常並列実行、T-BASE、影響する回帰群を完了する。新targetのCI列挙、test matrix、開発手順を更新する。必須ゲート下の実機結果を保存する。
- [ ] M8を目的に応じて記録する。重複整理は保証と保守性、fixture／CI高速化は実測効果を完了条件にする。件数減少や時間短縮を機能・セキュリティの不足と交換しない。
- [ ] PRに対象名、保証対応表、実行環境とログ、M8、未検証項目、切り戻し単位を記載する。未検証の経路を完了扱いにしない。

## 4 PRの完了・切り戻し・引継ぎ

### 4.1 PRの完了記録

各RFのチェックを完了にする前に、次をPR本文またはリポジトリ内の検証記録へ残す。未実行項目を成功に含めず、測定値と目標値を区別する。

| 項目 | 記載内容 |
|---|---|
| 作業と基準 | RF番号、親SHA、候補SHA、未commit差分の有無、依存RFの完了commit |
| 問題と変更 | 具体的な入力・契機、変更前後の結果、変更ファイル、採用した内部設計 |
| 外部契約 | wire、KDL、policy hash、監査、report、終了コード、失敗段階の差分。意図する修正は個別に記載 |
| 保証 | 影響する不変条件とそれを確認したテスト。削除・移動は旧→新のassertion対応 |
| 検証 | OS・architecture・toolchain・features・fixture・権限・ゲート、実コマンド、終了コード、実行・失敗・skip・0件の内訳 |
| 性能 | M番号、入力hash、cache状態、反復数、元データ、A/Aの揺れ、A/B比較、CPU・時間・メモリ、未測定指標 |
| CI | 対象SHA、workflow／job、結果、artifact。target移行時は実行selectorの追従 |
| 残件 | 未検証経路、採用を保留した案と理由、必要な環境、次の作業 |
| 戻し方 | 戻すcommit単位、依存する後続PR、残す不具合修正、確認するcleanup |

RF番号が同じでも複数PRへ分割できる。その場合は範囲と完了条件を各PRに書き、RF全体を完了にするのは全条件を満たした後にする。計画の依存・範囲・採否を変える場合は[計画書](refactoring-plan-2026-11.ja.md)も更新する。単なるコマンド・配置・実行記録の具体化は本書を更新する。

### 4.2 切り戻し

製品に新旧両経路を恒久的に残さず、比較用実装はテスト用途に限定する。各PRの直前に、検証済みcommitとartifactを特定する。永続データ形式を変えない通常の内部変更はPR単位で戻せる設計にし、後続が新APIへ依存する場合は依存の逆順で戻す。

RF01・RF02・RF03の修正後は、性能変更の切り戻し先にもこれらの修正を含める。既知問題のある初期版へ機械的に戻さない。修正自体に回帰があれば、修正を保つ最小パッチまたは未リリース状態での再作業を優先する。

RF-Tの問題はtarget移動・fixture共有・CI集約の単位で戻す。旧targetへ戻すときはselectorとtest matrixも同時に戻し、RF-T02で修正した失敗判定と代替の子孫検証を維持する。CI結果参照が利用できない場合は検証を再実行する。

監査workerや実行中プロセスの所有権を、動作中のセッションで差し替えない。切替は既存手順でセッションを終了してから行い、drain結果と子孫回収を確認する。失敗時に監査モードやsandbox設定を緩めて運用を継続しない。

### 4.3 次のエージェントへの引継ぎ

会話履歴を読まなくても再開できるよう、担当RF、作業branch／SHA、変更済みファイル、完了したcheckboxと根拠、最後に実行したコマンド、残る失敗・未検証環境、元データの場所、次の一手を記録する。既存のユーザー変更と担当変更を区別する。原因不明の失敗を単なる環境要因として引き継がず、再現入力と実際の出力を添える。

推奨着手順は計画書の§4「実施順序とPRの分割」に従う。全作業を一度に進めず、担当RFを完了・検証・記録できる単位で進める。成果物の存在だけで完了とせず、機能・セキュリティ・実機検証・実測の各完了条件を確認する。
