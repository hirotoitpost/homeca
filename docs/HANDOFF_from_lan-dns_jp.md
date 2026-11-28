# 引継ぎ: lan-dns(宅内 DNS + Caddy)から homeca へ

作成: 2026-11-28 / 作成元: [hirotoitpost/lan-dns](https://github.com/hirotoitpost/lan-dns)

目的: 宅内の `http://novelai.lan` などを **HTTPS** にする。homeca の中間 CA と ACME で証明書を出し、lan-dns 側の Caddy が自動で取得・更新する。

> IP アドレスは例示用の値(`192.168.1.x`)に置き換えてある。実際の値は各自の `.env` や lan-dns の `config/` に書き、リポジトリには入れない。

---

## 1. いまの宅内ネットワーク(2026-11-28 時点)

| 項目 | 値 |
|---|---|
| ルーター | 光回線のホームゲートウェイ、`192.168.1.1`、LAN `192.168.1.0/24` |
| DHCP | ルーターが配る DNS を手動で設定:プライマリ `192.168.1.10`、セカンダリ `192.168.1.1` |
| 開発 PC(Windows 11) | `192.168.1.10`(ルーターの DHCP バインディングで固定)。Docker Desktop |
| 宅内 DNS | lan-dns(Docker、`192.168.1.10:53`)。`.lan` の名前を答え、広告をブロックし、それ以外は 1.1.1.1 / 8.8.8.8 へ転送 |
| リバースプロキシ | Caddy 2(Docker、`192.168.1.10:80`)。`http://novelai.lan` → この PC の 5173 番 |
| IPv6 | Wi-Fi の端末はグローバル IPv6 あり。ルーターは LAN へ自分の IPv6 DNS(リンクローカルアドレス)も配っていて、**このルーターではこれを止められない**(IPv6 全体のスイッチしか無い)。そのため端末はルーターの DNS も使うことがある |
| 将来 | lan-dns と Caddy を Raspberry Pi Zero 2 W(Linux、host ネットワーク)へ移す予定。IP は未定(例 `192.168.1.11`) |

使っている名前: `novelai.lan`(→ `192.168.1.10`)。今後も `*.lan` を増やす想定。

## 2. 先に決めること

### (a) ドメイン: `.lan` か `home.arpa` か

- homeca の既定は `home.arpa`(RFC 8375 で家庭用に予約済み)。lan-dns は今 `.lan` を使っている(予約された名前ではないが、家庭でよく使われる)。
- **`.lan` を使い続ける場合**、homeca 側を次のようにする。
  - 中間 CA: `-permit-dns lan`(`home.arpa` も使うなら `home.arpa,lan`)
  - `.env`: `ACME_ALLOWED_DOMAINS=lan`
- **`home.arpa` に移る場合**、lan-dns の `[records]` に `novelai.home.arpa` などを足し、Caddyfile のサイト名も変える。lan-dns 側は設定を変えるだけで、コードの変更は要らない。
- 名前制約は**中間 CA を作るときに埋め込まれる**ので、`rootca intermediate` を実行する前に決めること。

### (b) CA サーバーの置き場所と URL

- 当面は開発 PC `192.168.1.10` の Docker で動かす想定。8080 / 8443 / 443 は空いている(2026-11-28 に確認)。
- **`CA_HTTP_URL` は後から変えられない**(CRL / AIA として証明書に埋め込まれる)。lan-dns と Caddy は Pi に移るが、CA をどこに置くかは未定。候補は2つ。
  - IP で書く: `http://192.168.1.10:8080`。CA を PC に置き続けるならこれでよい。
  - 名前で書く: lan-dns の records に `ca.lan`(または `ca.home.arpa`)を足し、`http://ca.lan:8080` にする。CA を移しても DNS を書き換えるだけで済む。**おすすめ**。lan-dns が止まっていると CRL を取りに行けないが、家の中だけの話なので影響は小さい。
- `.env` の例:
  ```
  CA_HOSTNAMES=ca.lan,192.168.1.10
  CA_HTTP_URL=http://ca.lan:8080
  CA_HTTPS_URL=https://ca.lan:8443
  ACME_ALLOWED_DOMAINS=lan
  ACME_DNS_SERVER=192.168.1.10:53
  ```

## 3. lan-dns 側でやること(homeca ができてから)

1. **名前を足す**(`lan-dns/config/config.toml`)
   ```toml
   [records]
   "novelai.lan" = "192.168.1.10"
   "ca.lan" = "192.168.1.10"
   ```
2. **Caddy を ACME に向ける**(`lan-dns/config/Caddyfile`。テンプレートは `Caddyfile.example`)
   ```caddyfile
   {
   	acme_ca https://ca.lan:8443/acme/directory
   	acme_ca_root /etc/caddy/home-root-ca.pem
   }
   novelai.lan {
   	reverse_proxy {$APP_HOST:192.168.1.10}:5173
   }
   ```
   - サイト名から `http://` を外すと、Caddy は HTTPS で答え、証明書を自動で取得・更新する。
   - ルート証明書を `lan-dns/config/home-root-ca.pem` に置き、compose で `/etc/caddy/home-root-ca.pem` にマウントする(**まだ未設定**)。
   - `compose.windows.yaml` の 443 番の公開(コメントアウト済み)を有効にする。
3. 確かめる: `curl --cacert home-root-ca.pem https://novelai.lan/` が通ること。スマホでアドレスバーの ⚠ が消えること。

## 4. 気をつける点(Docker Desktop で実際に確かめたこと)

- **コンテナからこの PC の LAN の IP には届かない。** Caddy のコンテナから `192.168.1.10:5173` へはタイムアウトした。`host.docker.internal:5173` なら届いた。そのため lan-dns の Caddyfile は `{$APP_HOST}` を使い、Windows では `host.docker.internal` を渡している。
  - → **Caddy(コンテナ)から `https://ca.lan:8443`(= `192.168.1.10:8443`)にも届かない可能性が高い。** 対策の候補は次の3つ。
    - (1) Caddy の compose に `extra_hosts: ["ca.lan:host-gateway"]` を書き、`ca.lan` をホストに向ける。CA サーバーの証明書の SAN に `ca.lan` を入れておけば、名前は合う。
    - (2) homeca と lan-dns を同じ Docker ネットワークにつなぎ、コンテナ名で呼ぶ。この場合、SAN にコンテナ名も入れる。
    - (3) Pi に移したあとは host ネットワークになるので、この問題は起きない。
- **http-01 の検証の流れ:** homeca(コンテナ)が `http://novelai.lan/.well-known/acme-challenge/…` に接続して確かめる。名前解決は `ACME_DNS_SERVER=192.168.1.10:53`(lan-dns)で `192.168.1.10` になる。しかし上と同じ理由で、homeca のコンテナから `192.168.1.10:80` に届かないかもしれない。**ここは最初に確かめること。** 届かない場合は、homeca の compose に `extra_hosts: ["novelai.lan:host-gateway"]` を書くか、lan-dns と同じ Docker ネットワークに入れて解決する。
- **ACME を受け付ける送信元(`ACME_ALLOWED_CIDRS`):** Docker Desktop では、送信元が NAT のアドレス(172.x / 192.168.65.x)になる。既定の「プライベートアドレス全体」のままにしておくこと。
- **Windows のファイアウォール:** 受信許可は「Docker Desktop Backend」(Public プロファイル)で済んでいる。PC のネットワークは Public。

## 5. 端末へのルート証明書の配布

| 端末 | 注意 |
|---|---|
| Android(主に使っている端末) | 「ユーザー証明書」として入れる。**Chrome は信頼するが、多くのアプリは信頼しない**(Android 7 以降)。ブラウザで使う分には問題ない |
| iPhone / iPad | `.mobileconfig` を入れたあと、「証明書信頼設定」をオンにする |
| Windows(開発 PC) | 「信頼されたルート証明機関」に入れる。Firefox を使うなら別に設定が要る |

- 端末のブラウザが「セキュア DNS(DoH)」を使っていると、`.lan` の名前が引けない。各端末でオフにしてもらう。
- 名前制約付きの中間 CA で運用するので、ルート証明書を入れても、信頼される範囲は `.lan`(などの)名前に限られる。

## 6. lan-dns 側の参考ファイル

- `README.md`: 使い方、Docker、Caddy、端末の設定
- `compose.windows.yaml` / `compose.yaml`: Windows 用 / Pi 用(lan-dns と Caddy)
- `Caddyfile.example`: Caddy の設定。HTTPS 用のコメント付き
- `config/`(Git に入れない): 実際の `config.toml` と `Caddyfile`

## 7. 未決定・TODO

- [x] ドメインを `.lan` にするか `home.arpa` にするか → 中間 CA の名前制約
- [x] `CA_HTTP_URL` を IP で書くか名前(`ca.lan`)で書くか
- [x] Docker Desktop で、コンテナからホストの公開ポートに届くか(ACME と http-01 の両方)を確かめる
- [ ] lan-dns の compose に、ルート証明書のマウントと 443 番の公開を追加する(lan-dns 側の作業)
- [ ] Pi に移すときの IP と、CA をどこに置くか

---

## 8. homeca 側の決定と確認結果(2026-11-28)

### 決めたこと

| 項目 | 決定 | 理由 |
|---|---|---|
| ドメイン | 中間 CA の名前制約は `-permit-dns lan,home.arpa`、`ACME_ALLOWED_DOMAINS=lan` | 今は `.lan` のまま(lan-dns 側の変更なし)。将来 `home.arpa` に移るときも `.env` を変えるだけで、中間 CA を作り直さなくてよい |
| IP の名前制約 | `-permit-ip 192.168.1.0/24` | 宅内 LAN の範囲だけに絞る(Pi も同じ範囲に置く想定) |
| `CA_HTTP_URL` | `http://ca.lan:8080` | CA を移しても lan-dns の records を書き換えるだけで済む |
| `CA_HTTPS_URL`(ACME) | `https://ca.lan:8443`(ACME は `https://ca.lan:8443/acme/directory`) | 同上。CA サーバーの証明書の SAN は `ca.lan, 192.168.1.10` |
| 届かせ方 | Docker ネットワークを共有する(下記) | コンテナどうしで直接話すので、ホストの経路やポートの公開のしかたに左右されない |

### Docker Desktop で確かめたこと(homeca のコンテナから)

| 宛先 | 結果 |
|---|---|
| `192.168.1.10:80`(Caddy)、`:53`(lan-dns)、`:11434` | ❌ どのポートもタイムアウト |
| `host.docker.internal:11434`(`0.0.0.0` で公開) | ✅ 届く |
| `host.docker.internal:80`(Caddy は `192.168.1.10:80` だけで公開) | ❌ 届かない |
| `lan-dns_default` 上の別名 `probe-test.lan`(テスト用コンテナ) | ✅ 内蔵 DNS で引けて、HTTP も通る |
| `lan-dns_default` 上で、別名のない `novelai.lan` | 192.168.1.10 に解決される → 届かない |

- そのため、資料 2. の例にある `ACME_DNS_SERVER=192.168.1.10:53` は**使わない**(空にして、Docker の内蔵 DNS に任せる)。
- homeca は `compose.network.yaml` で caserver を `lan-dns_default` にも参加させ、別名 `ca.lan` を付ける(`.env` の `COMPOSE_FILE` / `SHARED_NETWORK` / `SHARED_NETWORK_ALIAS`)。**lan-dns を先に起動しておく**こと(ネットワークが無いと caserver が起動しない)。順番は下の「起動と停止の順番」を参照。

### lan-dns 側でやること(3. に追加)

1. Caddy(`proxy` サービス)に、http-01 で使う名前をネットワーク別名として付ける。名前を増やすたびにここにも足す。
   ```yaml
   services:
     proxy:
       networks:
         default:
           aliases:
             - novelai.lan
   ```
2. Caddy → `https://ca.lan:8443` は、同じネットワーク上の caserver の別名 `ca.lan` で届く。`extra_hosts` は要らない。
3. ネットワーク名 `lan-dns_default` は lan-dns の `compose.windows.yaml` で明示している。変える場合は homeca の `.env` の `SHARED_NETWORK` も合わせる。
4. ルート証明書: `homeca/data/ca/root.crt`(中間 CA を作ると出力される)。`http://192.168.1.10:8080/` の配布ページからも取れる。これを `lan-dns/config/home-root-ca.pem` に置く。

### 起動後の確認(2026-11-28、caserver 起動済み)

| 確認 | 結果 |
|---|---|
| ホスト → 配布ページ `http://ca.lan:8080/`(`--resolve` で 192.168.1.10)/ `http://192.168.1.10:8080/` | ✅ 200 |
| ホスト → `/certs/root.crt`、`/crl/root.crl` | ✅ 200 |
| ホスト → `https://ca.lan:8443/admin` | ✅ 認証なし 401、認証あり 200。HTTP の `/admin` は HTTPS へ 302 |
| ホスト → ACME ディレクトリ | ✅ ただし Windows の curl(Schannel)は失効確認で失敗する(下記) |
| `lan-dns_default` 上のコンテナ → `ca.lan` | ✅ caserver に解決され、配布ページ 200、ACME ディレクトリはルート証明書で TLS 検証して取得できた |

- **Windows の失効確認:** Schannel(Windows の curl、Edge などの一部アプリ)は、証明書の CRL `http://ca.lan:8080/crl/...` を取りに行く。`ca.lan` が引けないと `CERT_TRUST_REVOCATION_STATUS_UNKNOWN` で接続が失敗する。**lan-dns の records に `ca.lan` を足して解消済み**(2026-11-28 に lan-dns 側と homeca 側の両方で、失効確認ありで 200 を確認)。

### 起動と停止の順番(Docker Desktop で共有ネットワークを使う場合)

`lan-dns_default` は lan-dns の compose プロジェクトが作り、homeca の caserver はそこに参加している。

| 操作 | 手順 |
|---|---|
| 起動 | ① lan-dns(`.env` が必須。`LAN_DNS_IP`、`APP_HOST` を `.env.example` からコピーして書く)→ ② homeca(`docker compose up -d`) |
| 停止 | ① homeca(`docker compose down` でよい)→ ② lan-dns。または両方とも `docker compose stop` |
| 注意 | homeca が動いているときに lan-dns で `docker compose down` をすると、共有ネットワークを消そうとして caserver の接続が切れる。lan-dns だけ止めたいときは `stop` を使う |
| PC の再起動後 | 両方とも `restart: unless-stopped` で自動で起動するが、caserver がネットワークより先に起動して失敗したら、`docker compose up -d` をやり直す |
