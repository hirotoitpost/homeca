# HomeCA

English | [日本語](docs/README_jp.md)

A private certificate authority for a home network: an **offline root CA**, an always-on
**intermediate CA** with an **ACME server**, a **web admin UI**, and a **page that installs the root
certificate** on phones and PCs. Written in Go using only the standard library; runs in Docker.

> **Disclaimer:** This is a personal project for home LANs. It is not meant to run a CA on the
> public internet.

## Features

| Status | Feature |
|--------|---------|
| ✅ | Offline root CA; key encrypted with a passphrase (PBKDF2-SHA256 600k + AES-256-GCM) |
| ✅ | Intermediate CA with optional name constraints (e.g. only `home.arpa`, `192.168.0.0/16`) |
| ✅ | ACME (RFC 8555): `http-01`, `dns-01` (wildcards) — Caddy, Traefik, certbot, acme.sh |
| ✅ | Web admin UI: issue (server-generated key or CSR), list, revoke |
| ✅ | CRL and AIA over HTTP; intermediate CRL refreshed automatically |
| ✅ | Root certificate install page: `.mobileconfig` (iOS / iPadOS / macOS), `.crt` (Android / Windows) |
| ✅ | The CA server issues and renews its own HTTPS certificate |

## How it works

```
[offline]   rootca ── root key (encrypted) ──┐ signs
                                             ▼
[always on] caserver ── intermediate CA ── leaf certificates (ACME / manual)
  :8080 HTTP  … install page, CRL, AIA (reachable before the root is trusted)
  :8443 HTTPS … ACME, admin UI (/admin)
```

- The root key never touches the running server. Keep `ROOT_CA_DIR` on a USB drive and unplug it.
- If the intermediate key leaks, name constraints limit the damage to your LAN names, and the root can
  revoke it.

## Requirements

- **Docker** (Docker Desktop on Windows, or Docker on Linux / NAS)
- A fixed LAN IP for the CA host (DHCP reservation on your router)
- Go 1.24+ only for development

## Quick start

```powershell
copy .env.example .env      # edit CA_HOSTNAMES, CA_HTTP_URL, CA_HTTPS_URL, ADMIN_PASSWORD
docker compose build

# root CA (asks for a passphrase twice, 12+ characters)
docker compose run --rm rootca init -cn "My Home Root CA"

# intermediate CA (-http-url must equal CA_HTTP_URL in .env)
docker compose run --rm rootca intermediate `
  -http-url http://192.168.1.10:8080 -permit-dns home.arpa -permit-ip 192.168.0.0/16

docker compose up -d
```

> **Do not change `CA_HTTP_URL` later.** It is embedded in every certificate as the CRL location.
> Use an IP address if you have no home DNS.

- Install page: `http://192.168.1.10:8080/` — open it on each device
- Admin UI: `https://192.168.1.10:8443/admin`
- ACME directory: `https://192.168.1.10:8443/acme/directory`

On iPhone / iPad, after installing the profile, turn the root on in
**Settings → General → About → Certificate Trust Settings**.

## ACME clients

ACME clients verify the CA server's HTTPS certificate, so the machine running the client also needs
the root certificate. For `http-01`, the CA container must be able to resolve the host name; use
`extra_hosts` or `dns` in `compose.yaml` if you have no home DNS.

**Docker Desktop:** containers cannot reach the host's own LAN IP on any port. If the ACME client
(e.g. a Caddy container) runs on the same PC, put both on one Docker network with
[`compose.network.yaml`](compose.network.yaml): set `COMPOSE_FILE=compose.yaml;compose.network.yaml`,
`SHARED_NETWORK` (the other project's network) and `SHARED_NETWORK_ALIAS` (a name from
`CA_HOSTNAMES`, e.g. `ca.lan`) in `.env`. Give the client's container a network alias for each
`http-01` name (e.g. `novelai.lan`) and leave `ACME_DNS_SERVER` empty so Docker's DNS answers.
The other project owns the network: start it first and stop HomeCA first. Running
`docker compose down` there while `caserver` is attached tries to remove the network and cuts
`caserver` off; use `docker compose stop` to stop only the other project.

```caddyfile
{
	acme_ca https://192.168.1.10:8443/acme/directory
	acme_ca_root /etc/caddy/home-root-ca.pem
}
```

```bash
sudo REQUESTS_CA_BUNDLE=home-root-ca.pem certbot certonly --standalone \
  --server https://192.168.1.10:8443/acme/directory -d nas.home.arpa
acme.sh --issue --standalone -d nas.home.arpa \
  --server https://192.168.1.10:8443/acme/directory --ca-bundle home-root-ca.pem
```

Traefik: `caServer=https://192.168.1.10:8443/acme/directory` and `LEGO_CA_CERTIFICATES=home-root-ca.pem`.
Wildcards (`*.apps.home.arpa`) need `dns-01`; set `ACME_DNS_SERVER` to the DNS that serves the TXT record.

## Operations

| When | Task |
|---|---|
| Automatic | ACME renewals (client side), intermediate CRL (7-day validity), the server's own certificate |
| **Yearly** | Re-sign the root CRL: `docker compose run --rm rootca crl` (warned 30 days before) |
| Every 5 years | New intermediate: `rootca intermediate -force ...`, then `docker compose restart caserver`; re-issue manual certificates |
| Key leak | `rootca show` → `rootca revoke -serial <hex> -reason 1`, then create a new intermediate |

Back up `./data/` (intermediate key, `state.json`) and the root CA drive separately. A lost root
passphrase cannot be recovered.

## Configuration (`.env`)

| Variable | Default | Meaning |
|---|---|---|
| `CA_HOSTNAMES` | (required) | SANs of the CA server's own certificate (comma-separated, IPs allowed) |
| `CA_HTTP_URL` | `http://<first>:8080` | Install page, CRL and AIA URL |
| `CA_HTTPS_URL` | `https://<first>:8443` | ACME and admin UI URL |
| `ADMIN_USER` / `ADMIN_PASSWORD` | `admin` / (required, 12+) | Admin UI Basic auth |
| `ACME_ALLOWED_DOMAINS` | `home.arpa` | Domain suffixes ACME may issue for |
| `ACME_CERT_DAYS` | `90` | ACME certificate lifetime (max 825) |
| `ACME_ALLOWED_CIDRS` | private ranges | Source addresses allowed to use ACME; `*` for any |
| `ACME_DNS_SERVER` | (container default) | DNS used for validation, e.g. `192.168.1.1:53` |
| `SHARED_NETWORK` / `SHARED_NETWORK_ALIAS` | (none) | With `compose.network.yaml`: Docker network to join and the alias there |

## Limitations

- Not supported: ACME `tls-alpn-01`, `key-change`, IP identifiers (issue IP certificates from the
  admin UI), OCSP
- Anyone on the LAN can create an ACME account; issuance is limited by allowed domains, source
  addresses and name constraints
- Android apps generally ignore user-installed CAs (browsers trust them)

## Development

```bash
go vet ./...
go test ./...
go build ./cmd/...
```

Layout: `cmd/rootca` (offline CLI), `cmd/caserver` (server), `internal/pki` (keys, certificates),
`internal/ca` (issuance, revocation, CRL), `internal/acme` (ACME), `internal/web` (UI, install page),
`internal/store` (JSON persistence). See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
