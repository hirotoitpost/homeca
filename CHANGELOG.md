# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `compose.network.yaml` (optional) — joins `caserver` to another compose project's Docker network
  with an alias, for Docker Desktop where containers cannot reach the host's LAN IP
- `docs/HANDOFF_from_lan-dns_jp.md` — handoff notes from the lan-dns (home DNS + Caddy) project,
  with the decisions and test results on the homeca side

### Changed

- Docs: start / stop order when sharing a Docker network (start the other project first, stop
  HomeCA first, `docker compose stop` instead of `down` on the other side)
- `docs/HANDOFF_from_lan-dns_jp.md`: real LAN addresses replaced with example values; the Windows
  revocation check issue is marked as resolved

### Planned

- ACME `tls-alpn-01` challenge
- Tests for the ACME server and the web UI

---

## [0.1.0] - 2026-11-28

### Added

- **Offline root CA (`rootca`)** — `init`, `intermediate`, `crl`, `revoke`, `show`. The root key is
  encrypted with PBKDF2-SHA256 (600,000 iterations) and AES-256-GCM
- **Intermediate CA** with optional DNS / IP name constraints, EKU serverAuth / clientAuth, CRL and AIA
- **CA server (`caserver`)** — issues and renews its own HTTPS certificate, refreshes the
  intermediate CRL, serves the root CRL, warns before the root CRL or intermediate expires
- **ACME server (RFC 8555)** — `http-01` and `dns-01` (wildcards), RS / PS / ES / EdDSA account keys,
  authorization reuse for renewals, revocation, allowed domains and source CIDRs
- **Web admin UI** — issue with a server-generated key or a CSR, list, revoke; Basic auth, CSRF token
- **Install page** — `.mobileconfig` for iOS / iPadOS / macOS, `.crt` / `.pem` for Android, Windows, Linux
- Docker image and `compose.yaml` (`rootca` runs with no network)
- English and Japanese docs: README, CONTRIBUTING, SECURITY
