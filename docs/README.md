# Documentation

Start with the [project overview and quick start](../README.md), or the
[日本語 README](../README.ja.md).

| Purpose / 目的 | Document / ドキュメント |
|---|---|
| End-to-end quick start / クイックスタートの詳細手順 | [Quick Start Walkthrough](quickstart.md) / [クイックスタート詳解](quickstart.ja.md) |
| Create, edit, and verify a policy / ポリシーの作成・調整・検証 | [Writing a policy](policy-authoring.md) / [ポリシー作成ガイド](policy-authoring.ja.md) |
| Give each tool its own permissions: move a policy to version 4 / ツールごとに権限を分ける（v4 への移行） | [Moving a policy to version 4](policy-v4-migration.md) / [ポリシーを v4 へ移行する](policy-v4-migration.ja.md) |
| Let an AI agent draft, diagnose, and operate policies safely / AI エージェントによるポリシーの作成・診断・運用 | [Agent guide](agent-guide.md) / [エージェントガイド](agent-guide.ja.md) |
| Commands, policies, platform limits, troubleshooting / 利用方法・設定・制約 | [User guide](guide.md) / [日本語ガイド](guide.ja.md) |
| Policy syntax / ポリシーの記述例 | [policy.example.kdl](../policy.example.kdl) |
| Architecture and invariants / モジュール構成・維持すべき条件 | [Module guide](modules.md) |
| Existing installations / 既存環境からの移行 | [Migration](archive/migration.md) / [移行ガイド](archive/migration.ja.md) |
| Development and verification / 開発・検証手順 | [Development](development.md) |
| Test workflow ownership and evidence format / テスト実行担当と証跡様式 | [Test matrix](test-matrix.md) |
| Cross-platform discovery permissions (planned) / discovery 権限モデルの共通化（将来対応） | [設計案](discovery-permission-model.ja.md) / [移行手順書](discovery-permission-model-instructions.ja.md) |
| Design of per-tool OS permissions and cross-platform parity / ツール権限の分離と OS 間の統一の設計 | [設計書](tool-permission-isolation.ja.md) |
| Limiting the destinations of each tool on Windows (planned) / Windows でツールごとに接続先を絞る設計（将来対応） | [設計書](windows-destinations.ja.md) |
| Refactoring scope, priorities, and acceptance / リファクタリングの対象・優先順位・採否 | [リファクタリング計画](refactoring-plan-2026-11.ja.md) |
| Refactoring tasks, verification, and handoff / リファクタリングの実装・検証・引継ぎ手順 | [PR別実装手順書](refactoring-pr-guide-2026-11.ja.md) |
| stdio hardening after public review (archived) / 公開後レビューを受けた stdio 運用強化（保管） | [作業計画](archive/stdio-hardening-plan.ja.md) / [作業手順書](archive/stdio-hardening-runbook.ja.md) / [作業記録](archive/stdio-hardening-results.ja.md) |
| ARM64 analysis and operational improvements (archived) / ARM64解析対応と運用改善（保管） | [作業計画](archive/arm64-security-plan.ja.md) / [作業手順書](archive/arm64-security-runbook.ja.md) / [作業記録](archive/arm64-security-results.ja.md) |
| Reporting a vulnerability / 脆弱性の報告 | [Security policy](../SECURITY.md) |
| Preparing a repository or release / リポジトリ公開・リリース | [Releasing](releasing.md) |

The English and Japanese user guides describe the same behavior. Update both
when changing user-facing options, policy semantics, or platform support.

英語版・日本語版のユーザーガイドは同じ仕様を説明します。オプション、ポリシーの意味、対応環境を変更するときは両方を更新してください。
