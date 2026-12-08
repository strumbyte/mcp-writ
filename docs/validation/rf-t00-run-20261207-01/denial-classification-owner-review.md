# `denial_classification` CI owner再確認 (2026-12-07)

## 確認結果

- target: `tests/denial_classification.rs` / integration target `denial_classification`
- 現行HEAD `186dc18062e1b650366125aa512a0cfa46999c08` のWindows default `--list`では10件登録。
  - `rf01_fixture_classification`: 1件
  - `common::kdl::tests::*`: 9件
- この9件はRF-T01で単独target `common_kdl`へ移し、helper側の重複登録を除く削除/移動候補である。したがって `denial_classification` は削除候補を含むtargetである。

## CI owner確認

確認した記録:

- `raw/workflow-selectors.stdout`: `.github/workflows` の `--test` / `--features` / `MCP_WRIT_REQUIRE_` 抽出
- `docs/test-matrix.md`
- `inventory-analysis.json` の `metadata_targets_without_workflow_selector`

結果:

- `ci.yml` / `linux-tests.yml` / `platform-tests.yml` / `pr-checks.yml` のintegration testコマンドは明示的な `--test` 列挙であり、そこに `denial_classification` は無い。
- `denial_classification` というtarget名は `docs/test-matrix.md` にも無い。
- VM/manual script経由のownerも確認できない。

## 判定

`denial_classification` は削除候補を含むにもかかわらず、現行記録ではCIで実行する責任者・targetを特定できない。RF-T00の完了条件「削除候補のすべてに対応先または保留理由があり、CIで実行する責任者・targetが特定できる」は、この点について未充足である。

RF-T00の範囲は棚卸しと記録であり、workflowやtest matrixへownerを新設する修正は行っていない。後続でownerを登録するか、意図的にCIへ載せない判断と根拠を記録するまではRF-T00を完全完了としない。

## 決定 (2026-12-07追記)

GitHub Actionsの利用枠が残っていないため、新規のCI実行・CIへのowner追加をRF-T00の完了条件にしない方針へ変更された。これに従い、本targetの責任を以下の通り記録する。

- 現状: denial_classification はどのworkflowでも実行されていない（確認済みの確定事実）。
- 実行証跡: Windows local 10/10 pass、Linux x86_64 container 10/10 pass（RF-T00 baseline）。
- 意図的判断: CIへのowner登録は行わない。9/10件はRF-T01でcommon_kdl単独targetへ移動/削除予定であり、残る
f01_fixture_classificationのowner登録判断はRF-T01の移行作業に帰属させる。
- 責任: owner登録の最終判断はRF-T01実施者。それまでCI未実行は未登録の意図的状態であり、不明瞭な抜けではない。

この記録をもって「confirmed outcomeとresponsibilityの記録」とし、RF-T00のこの論点は解決済みとする。
