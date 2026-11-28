# HomeCA — 自宅ネットワーク用プライベート認証局

[English](../README.md) | 日本語

> **免責:** 個人の作品です。家庭内 LAN での利用を想定しており、公開インターネット向けの CA としての利用は想定していません。

Go の標準ライブラリだけで書いた、自宅 LAN 向けのルート CA / 中間 CA / ACME サーバーです。

- **ルート CA はオフライン運用**:秘密鍵はパスフレーズで暗号化 (PBKDF2-SHA256 60万回 + AES-256-GCM) し、USB メモリ等に保管
- **中間 CA が常時稼働**して署名。名前制約 (`home.arpa` だけ、など) を付けられるので、万一漏れても被害を LAN 内の名前に限定できます
- **ACME (RFC 8555)**:`http-01` / `dns-01`(ワイルドカード可)。Caddy・Traefik・certbot・acme.sh などで自動発行・自動更新
- **Web 管理 UI**:手動発行(鍵の自動生成 or CSR 貼り付け)、一覧、失効
- **CRL / AIA 配布**:中間 CA の CRL は自動更新、ルート CRL はオフラインで発行して配置
- **端末への配布ページ**:iPhone/iPad/Mac 用 `.mobileconfig`、Android/Windows 用 `.crt`、手順つき

```
[オフライン] rootca ── ルート鍵(暗号化) ─┐ 署名
                                          ▼
[常時稼働] caserver ── 中間CA ── 末端証明書(ACME / 手動)
  :8080 HTTP  … 配布ページ・CRL・AIA(証明書を入れる前の端末でも開ける)
  :8443 HTTPS … ACME・管理UI(/admin)
```

## 1. 準備

Windows の Docker Desktop で動かす前提です(Linux / NAS でも同じ手順)。

1. CA サーバーを動かす PC の IP を固定します(ルーターで DHCP 予約。例 `192.168.1.10`)。
2. `.env.example` を `.env` にコピーして編集します。最低限 `CA_HOSTNAMES` / `CA_HTTP_URL` / `CA_HTTPS_URL` / `ADMIN_PASSWORD` を設定してください。
3. ビルドします。

```powershell
docker compose build
```

> **`CA_HTTP_URL` は後から変えないでください。** 中間 CA と各証明書に CRL の場所として埋め込まれます。家庭内 DNS がない場合は IP アドレスで書くのが確実です。

## 2. ルート CA と中間 CA を作る(初回のみ)

ルート CA の保存先は `.env` の `ROOT_CA_DIR`(既定 `./root-ca`)。USB メモリを使うなら `ROOT_CA_DIR=E:/homeca-root` のように指定します。

```powershell
# ルートCA(パスフレーズを2回入力。12文字以上)
docker compose run --rm rootca init -cn "My Home Root CA"

# 中間CA(-http-url は .env の CA_HTTP_URL と同じ値)
docker compose run --rm rootca intermediate `
  -http-url http://192.168.1.10:8080 `
  -permit-dns home.arpa `
  -permit-ip 192.168.0.0/16
```

- `-permit-dns` / `-permit-ip` は**名前制約**です。空にすると制限なしになります。複数はカンマ区切り(例 `home.arpa,lan`)。
- 中間 CA の鍵・証明書・ルート証明書・ルート CRL は `./data/ca/` に書き出されます。
- 作業が終わったら、`ROOT_CA_DIR` の媒体を取り外して保管してください(PC にコピーを残さない)。

## 3. CA サーバーを起動

```powershell
docker compose up -d
docker compose logs -f caserver
```

- 配布ページ: `http://192.168.1.10:8080/`
- 管理 UI: `https://192.168.1.10:8443/admin`(ユーザー `admin` / `.env` のパスワード)
- ACME: `https://192.168.1.10:8443/acme/directory`

Windows ファイアウォールで 8080 / 8443 の受信が許可されているか確認してください。

## 4. 端末にルート証明書を入れる

各端末のブラウザで `http://192.168.1.10:8080/` を開き、OS ごとの手順に従ってください。
**iPhone/iPad はプロファイルのインストール後に「設定 → 一般 → 情報 → 証明書信頼設定」でオンにする**のを忘れずに。
表示される SHA-256 フィンガープリントが `rootca show` の値と一致することを確認してから入れてください。

## 5. ACME クライアントの設定例

どのクライアントも「CA サーバー自身の HTTPS 証明書」を検証するため、**ACME クライアントを動かすマシンにもルート証明書が必要**です(OS に入れるか、下のように個別指定)。

`http-01` は CA サーバーから `http://<ホスト名>/.well-known/acme-challenge/...`(ポート 80)へ接続して検証します。対象ホスト名が CA サーバー(コンテナ)から名前解決できる必要があります。家庭内 DNS がない場合は `compose.yaml` の `extra_hosts` か `dns` を使ってください。

**Docker Desktop の場合:** コンテナからホスト自身の LAN IP には、どのポートにも届きません。ACME クライアント(Caddy のコンテナなど)が同じ PC にあるときは、[`compose.network.yaml`](../compose.network.yaml) で同じ Docker ネットワークにつなぎます。`.env` に `COMPOSE_FILE=compose.yaml;compose.network.yaml`、`SHARED_NETWORK`(相手のネットワーク名)、`SHARED_NETWORK_ALIAS`(`CA_HOSTNAMES` に入れた名前、例 `ca.lan`)を書きます。相手のコンテナには `http-01` で使う名前(例 `novelai.lan`)をネットワーク別名として付け、Docker の DNS が答えるように `ACME_DNS_SERVER` は空にしておきます。

ネットワークを持っているのは相手のプロジェクトなので、**起動は相手が先、停止は HomeCA が先**です。caserver がつながったまま相手側で `docker compose down` をすると、ネットワークを消そうとして caserver の接続が切れます。相手だけを止めるときは `docker compose stop` を使ってください。

**Caddy**

```caddyfile
{
	acme_ca https://192.168.1.10:8443/acme/directory
	acme_ca_root /etc/caddy/home-root-ca.pem
}
nas.home.arpa {
	reverse_proxy 127.0.0.1:5000
}
```

**certbot**

```bash
sudo REQUESTS_CA_BUNDLE=/path/home-root-ca.pem certbot certonly --standalone \
  --server https://192.168.1.10:8443/acme/directory -d nas.home.arpa -m you@example.com --agree-tos
```

**acme.sh**

```bash
acme.sh --issue --standalone -d nas.home.arpa \
  --server https://192.168.1.10:8443/acme/directory --ca-bundle /path/home-root-ca.pem
```

**Traefik**:`certificatesResolvers.home.acme.caServer=https://192.168.1.10:8443/acme/directory`、環境変数 `LEGO_CA_CERTIFICATES=/path/home-root-ca.pem`

**ワイルドカード**(`*.apps.home.arpa`)は `dns-01` のみ対応です。`_acme-challenge.apps.home.arpa` の TXT を引ける DNS が必要です(`ACME_DNS_SERVER` で検証用 DNS を指定できます)。

## 6. 運用

| いつ | 作業 |
|---|---|
| 自動 | ACME 証明書の更新(クライアント側)、中間 CA の CRL 更新(7日有効・3日前に再生成)、CA サーバー自身の証明書更新 |
| **年1回** | ルート CRL の更新(既定365日。期限30日前から管理画面とログに警告)<br>`docker compose run --rm rootca crl` → `docker compose restart` は不要 |
| 5年ごと | 中間 CA の更新(残り180日で管理画面に警告)<br>`docker compose run --rm rootca intermediate -force -http-url ...` → `docker compose restart caserver`<br>旧中間 CA は `.bak` として退避されます。手動発行した証明書は再発行してください(ACME の証明書は次の更新で自動的に切り替わります) |
| 漏えい時 | 中間 CA の失効:`rootca show` でシリアル確認 → `rootca revoke -serial <16進> -reason 1`、新しい中間 CA を作成 |

**バックアップ**:`./data/`(中間 CA 鍵・発行履歴 `state.json`)と、ルート CA の媒体を別々に保管してください。ルート鍵のパスフレーズを忘れると復旧できません。

## 設定項目(.env)

| 変数 | 既定 | 説明 |
|---|---|---|
| `CA_HOSTNAMES` | (必須) | CA サーバー証明書の SAN(カンマ区切り、IP 可) |
| `CA_HTTP_URL` | `http://<先頭>:8080` | 配布ページ・CRL・AIA の URL |
| `CA_HTTPS_URL` | `https://<先頭>:8443` | ACME・管理 UI の URL |
| `ADMIN_USER` / `ADMIN_PASSWORD` | `admin` / (必須) | 管理 UI の Basic 認証 |
| `ACME_ALLOWED_DOMAINS` | `home.arpa` | ACME で許可するドメインのサフィックス |
| `ACME_CERT_DAYS` | `90` | ACME 証明書の有効日数(最大 825) |
| `ACME_ALLOWED_CIDRS` | プライベート全体 | ACME を受け付ける送信元。`*` で無制限 |
| `ACME_DNS_SERVER` | (コンテナ既定) | 検証時に使う DNS(例 `192.168.1.1:53`) |
| `SHARED_NETWORK` / `SHARED_NETWORK_ALIAS` | (なし) | `compose.network.yaml` を使うとき:参加する Docker ネットワークと、そこでの名前 |

> Docker Desktop (Windows) ではコンテナから見た送信元が NAT のアドレス (172.x) になるため、`ACME_ALLOWED_CIDRS` で LAN 内の端末を細かく絞ることはできません。

## セキュリティ上の注意

- ルート証明書を入れた端末は、この CA が発行したすべての証明書を信頼します。名前制約を付けた中間 CA で運用し、管理 UI のパスワードは長く。
- 管理 UI は HTTPS のみ。Basic 認証 + CSRF トークン + Origin チェック。
- Web UI で鍵を生成した場合、秘密鍵はサーバーに保存しません(発行直後の画面でのみダウンロード可)。
- ACME アカウントは誰でも作れます(許可ドメイン・送信元・名前制約で制限)。家の LAN を信頼できる前提の設計です。
- 非対応:ACME の `tls-alpn-01`、`key-change`、IP アドレス識別子(IP 入りの証明書は管理 UI から発行してください)、OCSP。

## 開発

詳しくは [CONTRIBUTING_jp.md](CONTRIBUTING_jp.md) と [SECURITY_jp.md](SECURITY_jp.md) を参照してください。

```bash
go test ./...
go build ./cmd/...
```

構成:`cmd/rootca`(オフライン CLI)、`cmd/caserver`(サーバー)、`internal/pki`(鍵・証明書共通処理)、`internal/ca`(発行・失効・CRL)、`internal/acme`(ACME)、`internal/web`(UI・配布)、`internal/store`(JSON 永続化)。

## ライセンス

[MIT](../LICENSE)
