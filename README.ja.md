# peekfeed

[![CI](https://github.com/tr4ube/peekfeed/actions/workflows/ci.yml/badge.svg)](https://github.com/tr4ube/peekfeed/actions/workflows/ci.yml)

[English](README.md) | [日本語](README.ja.md)

> 仮名（`peekfeed`）— プロジェクトの発展に合わせていつでも改名しやすい構成にしています。

**ハーネス非依存・読み取り専用の、AI コーディングエージェント／ボットセッション向けライブ共有ツール。**

実行中のエージェントセッション（または常駐ボットチャットの一部区間）を、ハッカソン・リモートペアプロ・マルチエージェント共同開発のチームメイトへオンライン共有できます。**相手のエージェント側**からもリアルタイムに作業状況を読み取れる一方で、自分のエージェントを操作されたり、クォータを消費されたり、秘密情報が漏れたりすることはありません。

---

## 主な特徴

- **Any Consumer（読み取り専用）** — エージェントは `/context.md`、MCP（stdio または Streamable HTTP）、`/api/stream/events` から参照できます。人はゲスト向け Web ビューアで閲覧できます。
- **Pluggable Publisher（配信元を差し替え可能）** — 共通の HTTP Push と JSONL 取り込みに対応し、軽量アダプターで Claude Code／Codex CLI のセッションログ、汎用 JSONL、T3 の Push とスレッドポーリングを扱えます。
- **オンライン前提・クラウド永続化ゼロ・すぐ貼れる共有体験**:
  - ローカルのホストサイドカー ＋ 差し替え可能な一時 HTTPS/WSS トンネル構成（Cloudflare Quick Tunnel を標準内蔵、独自トンネル向けの `--tunnel-cmd` にも対応）。
  - 中央サーバーへ履歴を永続保存しません。停止（`Ctrl-C` / `q` / Stop）や TTL 期限切れと同時にトンネルを閉じ、インメモリの一時添付ファイルも即座に破棄します。
  - **ループバック限定のホスト管理ロックダウン**: 管理ルート（`/host`, `/api/host/*`）はループバック（`127.0.0.1`）専用に固定され、外部トンネル経由のヘッダーが付いたアクセスは自動で `403` 拒否されます。
  - **ワンクリック Discord 共有 ＆ プライバシー安全な OGP カード**: Discord 向けの整形済み共有スニペットを 1 クリックでコピー可能。リンク展開時の OGP カードにも会話本文や秘密情報は一切含めません。
- **4 段階の決定論的ホスト側リダクション（通常イベントで 5ms 未満目標）**:
  1. **パス・ソースのブロックリスト**: `.env*`、`~/.ssh/**`、`*.pem`、`*.key`、各種認証ストア、システム／開発者プロンプト、個人メモリを送信前に除外。
  2. **`.env` リテラル値マスカー**: 共有開始時にワークスペース内の `.env*` をローカル読み込みし、一致する秘密値の生文字列を `[REDACTED:ENV]` へ置換。
  3. **シークレット・ローカルパス・PII スクラバー**: API キー（`sk-`, `ghp_`, `AIza`, `AKIA` など）、`Bearer` トークン、JWT、DB 接続文字列、秘密鍵、JSON/KV の `password`/`token`/`secret` フィールド、高エントロピー文字列、**ローカルホームパスの自動マスク**、およびオプションの PII マスクを実行。
  4. **プロジェクションゲート**: `rawStdout` と `rawFileContent` は**デフォルト OFF**。サーバーはホストが設定した公開範囲を適用します。
- **ボット向け履歴スライス・マルチスピーカー・サブエージェント・画像ポリシー**:
  - **柔軟な切り出し（Cutoff）**: `from_now` / `all` / `last_n` / `since_event` / `time_window` に対応。長く続くボットチャットでも「さっき進めていた作業だけ」をきれいに共有できます。
  - **マルチスピーカー ＆ サブエージェントの選択展開**: `human` / `agent` / `bot` / `subagent` の話者情報を保持。サブエージェントのトラックはデフォルトで要約のみに折りたたみ、見せたいトラックだけ個別に展開できます。
  - **3 段階の画像・添付ポリシー**: `summary_only`（デフォルト・最も安全）、`per_item_approve`（画像ごとに 1 クリックで公開／非公開切替）、`auto_share`（サイドカーから一時配信・クラウド保存なし）。
- **ホスト主導 ＆ エージェントフレンドリーな UX**:
  - **ターミナル TUI が標準**（`l` 公開範囲切替、`a` 自動／手動承認切替、`t`/`T` プリセットまたは任意 TTL、`y`/`n` ノック承認、`d` Discord 共有文コピー、`c` URL コピー、`p` Web プレビュー、`q` 停止）に加え、必要時だけ開けるミニマルなホスト Web プレビューを搭載。
  - **`--json` モード**: 自分のエージェントに共有の開始・設定・停止をそのまま任せられます。

---

## 動作要件

- **Bun** `>= 1.1`（推奨）**または** **Node.js** `>= 22`（ネイティブ TypeScript 実行に対応。**ランタイム依存ゼロ**、`node:*` 標準モジュールのみ使用）。
- オンライン共有用トンネル CLI（任意）: `cloudflared`（`bun run src/cli.ts tunnel install` または `--install-tunnel` でリポジトリ内の `.peekfeed/bin/cloudflared` へローカル導入可能）、または `--tunnel-cmd` で任意のトンネルツールを指定。
- T3 スレッドポーリング（任意・`--agent t3 --source poll`）: T3 ACP ランタイムを指す環境変数 `T3_ACP_MCP_NODE`（必要に応じて `T3_ACP_MCP_ENTRYPOINT`）が必要です。

---

## 5 秒で開始（パッチ不要・Zero-Patch Real-Time）

- **ブラウザーでワンクリック共有（引数ゼロ）** — `bun run src/cli.ts` を実行するだけでローカル専用（`127.0.0.1`）のセッション選択サーバーが起動し、トークン付きローカル URL を表示します。開いて **「このワークスペースをライブ共有」**（T3 / Antigravity / Cursor / 任意アプリ対応・パッチ不要・約 300ms リアルタイム）または実行中の Claude / Codex セッションを 1 クリックするだけで、そのまま Discord 用テキストをコピーできます。
- **ゼロパッチ Nonce Bind（`--bind`）** — `bun run src/cli.ts share --bind --auto --tunnel cloudflare` で表示される `echo pf-bind-...` をエージェントに 1 回だけ実行してもらうと、裏のプロバイダログを自動特定して以降トークン消費ゼロでリアルタイム配信します。
- **ユニバーサル Workspace ライブ（`--workspace-live`）** — `bun run src/cli.ts share --workspace-live --auto --tunnel cloudflare` で、どのアプリからでもファイル変更・差分・Git 進捗を即ライブ配信。意図や進捗メモはホスト画面の 1 行入力、`bun run src/cli.ts note "..."`（`--goal`）、またはホスト側 Publisher MCP（`bun run src/cli.ts mcp-publish`）からいつでも重ねられます。
- **デスクトップアプリ／AI に貼るだけ** — デスクトップアプリや CLI のエージェントに [peekfeed 共有スキル](skills/peekfeed-share/SKILL.md)（またはこのリポジトリ URL）を渡して「このセッションを peekfeed で共有して」と伝えるだけで始められます。

## クイックスタート

### 1. ローカルデモを試す（ターミナル TUI ＋ Web プレビュー）

```bash
bun run share:demo
```

### 2. アカウント不要でオンライン共有する（Cloudflare Quick Tunnel）

```bash
bun run src/cli.ts share --agent claude --demo --tunnel cloudflare --install-tunnel --auto --ttl 30m
```

### 3. 実際の Claude Code / Codex CLI / 汎用 JSONL セッションを共有する

```bash
# Claude Code セッション（今から先の分だけ・手動ノック承認・TTL 90分）
bun run src/cli.ts share \
  --agent claude \
  --session session.jsonl \
  --from-now \
  --ttl 90m \
  --tunnel cloudflare

# エージェント委譲向けの構造化 JSON モード（TUI なし）
bun run src/cli.ts share \
  --agent claude \
  --session session.jsonl \
  --auto \
  --ttl 2h \
  --tunnel cloudflare \
  --json
```

### 4. T3 ライブスレッドをリアルタイム同期して共有する

```bash
bun run src/cli.ts share \
  --agent t3 \
  --thread "$THREAD_ID" \
  --from-now \
  --tunnel cloudflare
```

### 5. T3 イベントを外部から Push する

1 つ目のターミナルで共有を開始し、同じディレクトリを開いた別のターミナルから、T3 スレッドのページを取得するたびに送信します。

```bash
# Host terminal
bun run src/cli.ts share --agent t3 --source ingest --auto --tunnel cloudflare --json
# Publisher terminal
bun run src/cli.ts ingest t3 --file thread-page.json
```

`ingest t3` は標準入力からも JSON を受け取ります。ローカルのホスト情報を使い、ホスト認証が必要なループバック専用の `POST /api/host/ingest/t3` にページを送信します。起動時の JSON と `.peekfeed/host.json` は手元だけで扱ってください。汎用の配信元は `POST /api/host/ingest` に正規化済みイベント 1 件または `events` 配列を送信できます。

### 6. 任意のエージェントから接続する（読み取り専用）

- **いちばん手軽な方法（任意のエージェントチャットに貼るだけ）**:
  ```text
  この共有セッションを読んで、いま何を作業しているか要約して: <share-url>/context.md
  ```
- **読み取り専用 MCP でライブ接続**:
  ```bash
  bun run src/cli.ts mcp <share-url>
  ```
  または `POST <share-url>/mcp` へ直接接続（Streamable HTTP JSON-RPC 2.0、`Authorization: Bearer <guestToken>`）。
  提供される読み取り専用ツール:
  - `peek_status` — 現在のゴール、変更中ファイル、折りたたみ中のサブエージェント、カーソル位置
  - `peek_recent_events` — `afterSeq` による差分取得に対応したリダクション済みイベント一覧
  - `peek_diff_summary` — 触れているファイルとリダクション済み変更サマリー
  - `peek_search` — リダクション済みイベントのキーワード検索
- **ターミナル／JSONL ストリームで購読**:
  ```bash
  bun run src/cli.ts watch <share-url> --json
  ```
- **1 秒未満の更新に対応する HTTP ロングポーリング** — ゲストとして `GET /api/stream/events?afterSeq=<cursor>&waitMs=500` にアクセスします。取得できるイベントがあれば即時に返し、最新位置まで取得済みなら新しいイベントかタイムアウトを待ちます。次のリクエストにはレスポンスの `nextCursor` を使ってください。`waitMs` の上限は 25 秒です。

---

## 公開範囲とゲスト Web ビューア

ホストは `--level all|chat_only|activity`、TUI の `[l]`、またはホスト Web UI で公開範囲の上限を設定します。

| モード | `--level` の値 | 内部設定値 |
| --- | --- | --- |
| All（デフォルト） | `all` | `activity_plus_chat` |
| Chat only | `chat_only` | `chat_only` |
| Logs only | `activity` | `activity_only` |

`chat` は引き続き `all`（`activity_plus_chat`）の別名です。

ホストが **All** を選ぶと、ゲストは Web UI で **All / Chat only / Logs only** をブラウザー内で自由に切り替えられます。エージェントは MCP や `/api/stream/events` でホストが許可したストリーム全体を取得でき、`/context.md` では最新 40 件のスナップショット要約も読めます。ホストが **Chat only** または **Logs only** を選んだ場合、サーバーは Web UI、`/context.md`、検索、ファイルやサブエージェントの要約、SSE のライブ更新すべてに公開範囲の上限を適用します。

- 依存ゼロで XSS 対策済みの Markdown 表示（見出し、コピーボタン付きコードブロック、表、リスト、安全な `http(s)` リンク）と、色分けされた unified diff プレビュー。
- 連続するツール呼び出しの折りたたみ、キーワードのライブ検索、クリックで絞り込める作業中ファイルのチップ、サブエージェントの詳細カード。
- スクロール位置に応じた自動追従と未読位置へのジャンプ、エージェント向けの案内をワンクリックでコピーできる **Copy for your Agent** ボタン。

---

## アーキテクチャ

```text
src/
├── core/
│   ├── model.ts        # SharedStream / StreamScope / DisclosureConfig / 話者・添付ファイル型定義
│   ├── scope.ts        # from_now / all / last_n / since_event / time_window と repo/channel/speaker フィルタ
│   ├── subagent.ts     # サブエージェント子トラック管理と折りたたみサマリー生成
│   ├── admission.ts    # 手動ノック承認キューと自動承認のライブ切替
│   └── stream.ts       # SharedStreamSession（TTL・ライブプレビュー・バックフィル・一時添付・Markdown ダイジェスト）
├── security/
│   ├── blocklist.ts    # Stage 1: 機密パス・認証情報・システム/開発者プロンプト・個人メモリのブロックリスト
│   ├── env-masker.ts   # Stage 2: ワークスペース内 .env リテラル値マスカー
│   ├── scrubber.ts     # Stage 3: シークレット・ローカルパス・JWT・接続文字列・高エントロピー・PII スクラバー
│   └── projection.ts   # Stage 4: 3 モードの公開範囲・rawStdout 抑制・サブエージェントおよび画像ポリシー適用
├── adapters/
│   ├── claude.ts       # Claude Code JSONL パーサー ＆ ライブテイラー
│   ├── codex.ts        # Codex CLI rollout JSONL パーサー ＆ ライブテイラー
│   ├── generic.ts      # ハーネス非依存の標準 JSONL アダプター
│   ├── jsonl-tailer.ts # ローテーション・途中行にも対応するインクリメンタルファイルテイラー
│   └── live-sync.ts    # カーソル駆動のリアルタイムポーリングブリッジ（T3 スレッド／ライブソース同期）
├── transport/
│   ├── cloudflare.ts   # Cloudflare Quick Tunnel アダプター ＆ リポジトリ内バイナリ導入
│   ├── command.ts      # 汎用 CLI トンネルアダプター（{port} テンプレート）
│   └── types.ts        # 差し替え可能なトランスポート契約（ローカルトンネル／将来の E2E リレー）
├── mcp/
│   └── server.ts       # 読み取り専用 MCP サーバー（stdio ＆ Streamable HTTP JSON-RPC 2.0）
├── server/
│   └── http.ts         # ローカルホストサイドカー（REST / SSE / /mcp / /context.md / 安全な OGP / ループバック限定管理 API）
├── web/
│   ├── discord.ts      # 1 クリック Discord 共有フォーマッター ＆ プライバシー安全な OGP カード生成
│   ├── markdown.ts     # 依存ゼロの Markdown・unified diff レンダラー
│   └── ui.ts           # ミニマルなホストプレビュー（1 クリック Discord 共有付き）＆ ゲスト読み取り専用ビューア
├── tui/
│   └── host-tui.ts     # 依存ゼロのホスト向けターミナル HUD
└── cli.ts              # CLI エントリポイント（share / ingest t3 / watch / mcp / tunnel install）
```

---

## 開発・テスト

GitHub Actions CI は main への push とプルリクエストで、Bun のテストとバンドルビルド、Node.js 24 のネイティブ TypeScript でのエクスポートと CLI ヘルプの動作確認を実行します。

セキュリティおよびリダクションのテストはすべて合成ダミーシークレットのみを使用し、実際の `.env` や認証ファイルは一切読み込みません。

```bash
bun test
```

## ドキュメント

- [docs/SPEC-v0.md](docs/SPEC-v0.md) — v0 仕様書、セキュリティ境界、マイルストーン

## ライセンス

[MIT](LICENSE)
