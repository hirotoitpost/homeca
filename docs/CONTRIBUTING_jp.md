# HomeCA への貢献

[English](../CONTRIBUTING.md) | 日本語

HomeCA に関心を持っていただきありがとうございます。このドキュメントは貢献の手引きです。

## 基本の流れ

1. **フォークとクローン**: リポジトリをフォークし、手元にクローンします
   ```bash
   git clone https://github.com/YOUR_USERNAME/homeca.git
   cd homeca
   ```

2. **ブランチ作成**: 下の命名規則に従います
   ```bash
   git checkout -b feature/YOUR_DESCRIPTION
   ```

3. **実装**: コードを編集し、テストとドキュメントを追加・更新します

4. **品質チェック**: 手元ですべて確認します
   ```bash
   gofmt -l .        # 何も表示されないこと
   go vet ./...
   go test ./...
   ```

5. **コミット**: [Conventional Commits](https://www.conventionalcommits.org/) に従います
   ```bash
   git commit -m "feat: add tls-alpn-01 challenge"
   ```

6. **プッシュと PR**: ブランチをプッシュし、GitHub でプルリクエストを作成します

## 貢献の種類

- **バグ修正**: Issue を参照し、テストケースを含め、PR の説明に修正内容を書いてください
- **新機能**: まず Issue で提案してください(新しいチャレンジ方式、UI 機能など)。テストとドキュメントも含めます
- **ドキュメント**: 分かりやすさの改善、例の追加、誤字修正、翻訳の改善
- **コード品質**: リファクタリング、最適化、テストカバレッジの改善

## 開発環境

### 必要なもの

- Go 1.24 以上
- Docker(コンテナのビルドと手動テスト用)
- Git
- エンドツーエンドテストを行う場合: `certbot`、`openssl`

### セットアップ

```bash
go build ./cmd/...
go test ./...
```

Docker を使わずにローカルで CA を動かす方法は、下の「手動のエンドツーエンドテスト」を参照してください。

## コーディング規約

### Go

- **フォーマッタ**: `gofmt`(未整形のファイルがあると CI が失敗します)
- **リンタ**: `go vet ./...`
- **依存関係**: 標準ライブラリのみ。外部モジュールの追加は事前に Issue で相談してください
  (依存はすべて CA の信頼の対象になるため)
- **利用者に見せるエラー**(CLI・Web UI・ACME の `detail`)は日本語、ログのキーは英語

### セキュリティ上のルール

- ルート CA の秘密鍵を暗号化せずに書き出さない。`caserver` で読み込まない
- 末端証明書用に生成した秘密鍵を保存しない
- 状態を変えるエンドポイントは、管理者認証 + CSRF か、JWS 付きの ACME に限る
- 発行する証明書は中間 CA・ルート CA の名前制約の範囲内に収める
- ACME の検証以外の外向き通信を追加しない

### Markdown

- 1 行は可能な範囲で 100 文字以内
- 英語版と日本語版(`docs/*_jp.md`)の内容をそろえる

### 言語

- **主**: ドキュメントは英語。コードのコメントは日本語でも可
- **副**: 主要なドキュメントは日本語訳も用意

## Git の運用とブランチ戦略

### ブランチ名

```
feature/[DESCRIPTION]    # 新機能
fix/[DESCRIPTION]        # バグ修正
docs/[DESCRIPTION]       # ドキュメント
refactor/[DESCRIPTION]   # リファクタリング
test/[DESCRIPTION]       # テストの追加・改善
chore/[DESCRIPTION]      # ビルド・依存関係など
```

### コミットメッセージ

[Conventional Commits](https://www.conventionalcommits.org/) に従います:

```
{feat|fix|docs|style|refactor|test|chore}: 短い説明

必要なら本文に、理由・内容・確認方法を書きます。
```

## PR のチェックリスト

- [ ] ブランチが `main` の最新に追従している
- [ ] コンフリクトがない
- [ ] テストがすべて通る: `go test ./...`
- [ ] 整形と vet が通る: `gofmt -l .` が何も表示しない、`go vet ./...`
- [ ] ドキュメントを更新した(README、`docs/README_jp.md`)
- [ ] CHANGELOG.md の Unreleased に追記した
- [ ] コミットメッセージが Conventional Commits に従っている
- [ ] PR の説明に関連する Issue を書いた

## テスト

- 新しい機能のテストはコードの隣(`*_test.go`)に書いてください
- ユニットテストは Docker・ネットワーク・本物のルート CA を必要としないこと
- 実行: `go test ./...`

### 手動のエンドツーエンドテスト

```bash
export ROOTCA_PASSPHRASE='test passphrase 123'
go build -o bin/ ./cmd/...
bin/rootca init -dir /tmp/hc/root
bin/rootca intermediate -dir /tmp/hc/root -out /tmp/hc/data/ca -http-url http://127.0.0.1:8080
CA_DATA_DIR=/tmp/hc/data CA_HOSTNAMES=127.0.0.1 ADMIN_PASSWORD=test-password-123 bin/caserver
```

その後、`REQUESTS_CA_BUNDLE=/tmp/hc/data/ca/root.crt` を付けて certbot を
`https://127.0.0.1:8443/acme/directory` に向けます(127.0.0.1 に解決され、
`ACME_ALLOWED_DOMAINS` で許可されたホスト名が必要です)。

## レビューの流れ

1. PR を出すときにレビュアーを指定する
2. レビューコメントには早めに対応する
3. 修正したら再レビューを依頼する
4. すべての会話を解決してからマージする

## サポート・質問

- **Issues**: バグ報告・機能要望
- **セキュリティ**: [SECURITY_jp.md](SECURITY_jp.md) を参照

## ライセンス

貢献したコードは MIT ライセンスで提供されることに同意したものとみなします。
