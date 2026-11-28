# Security

English | [日本語](docs/SECURITY_jp.md)

## Audit Summary

An internal review was conducted on **2026-11-28** covering all code in `cmd/` and `internal/`.

**Result: No security issues found.** Design notes and trust assumptions are listed below. A CA is
security-critical by nature: read this page before installing the root certificate on your devices.

---

## Trust Model

- Every device with the root certificate installed trusts **every certificate this CA issues**.
- The **root key is offline**: it exists only in `ROOT_CA_DIR`, encrypted with PBKDF2-SHA256
  (600,000 iterations) and AES-256-GCM. `caserver` never reads it. `rootca` runs with
  `network_mode: none` in `compose.yaml`.
- The **intermediate key is online** (`data/ca/intermediate.key`, mode 0600, unencrypted so the
  server can sign). Use name constraints (`-permit-dns`, `-permit-ip`) so a leaked intermediate can
  only sign names inside your LAN. Devices that enforce name constraints (modern browsers and OSes)
  will reject anything else.
- Leaf private keys generated in the web UI are shown once and **never stored**.

---

## Network Communication

| Direction | Purpose |
|---|---|
| Inbound HTTP `:8080` | Install page, root / intermediate certificates, CRLs (no secrets) |
| Inbound HTTPS `:8443` | ACME, admin UI |
| Outbound HTTP `:80` to ACME identifiers | `http-01` validation (redirects to 80/443 only, max 10) |
| Outbound DNS | `dns-01` validation, name resolution for `http-01` |

No data is sent to any external service. Outbound requests ignore proxy environment variables.

---

## Admin UI

- Served on HTTPS only (HTTP redirects). HTTP Basic auth with a password of 12+ characters,
  compared in constant time; a failed login is delayed by one second.
- State-changing requests require a per-process CSRF token and a matching `Origin` header.
- Responses set `Content-Security-Policy`, `X-Frame-Options: DENY` and `X-Content-Type-Options`.

---

## ACME Server

- JWS signatures are verified for every POST (RS256/384/512, PS256/384/512, ES256/384/512, EdDSA);
  `none` and HMAC are rejected. Nonces are single-use and expire after one hour. The `url` header
  must match the request path.
- **Account creation is open**, like public ACME CAs. Issuance is limited by
  `ACME_ALLOWED_DOMAINS`, `ACME_ALLOWED_CIDRS` (private ranges by default) and the CA's name
  constraints. Anyone on your LAN who can answer a challenge for a name can get a certificate for it.
- With Docker Desktop on Windows, the container sees NAT addresses, so `ACME_ALLOWED_CIDRS` cannot
  tell LAN devices apart.
- CSRs must contain exactly the order's DNS names; IP, e-mail and URI SANs are rejected.
- Not implemented: External Account Binding, rate limiting, CAA checks.

---

## Data Handling

| File | Contents | Sensitivity |
|---|---|---|
| `ROOT_CA_DIR/root.key.enc` | Root private key (encrypted) | **Critical** — keep offline |
| `data/ca/intermediate.key` | Intermediate private key | **High** |
| `data/server/tls.key` | CA server's HTTPS key | Medium |
| `data/state.json` | Issued certificates (no keys), ACME accounts' public keys, orders | Low |

The root passphrase can be given with `ROOTCA_PASSPHRASE` or typed in (it is echoed). Do not put it
in `.env` or shell history on shared machines.

---

## Code Inspection

The following dangerous patterns were searched for and **not found** in `cmd/` and `internal/`:

- Command execution: `os/exec`
- `unsafe`, `reflect`-based tricks, cgo (`CGO_ENABLED=0` builds)
- Third-party modules (standard library only; `go.mod` has no requirements)

`syscall` is used only for `SIGTERM` handling. Inline scripts in the admin UI are limited to the
download buttons; all template output is escaped by `html/template`.

---

## Dependencies

| Package | Purpose |
|---|---|
| Go standard library | `crypto/*`, `crypto/x509`, `net/http`, `html/template`, `encoding/json` |

Container base images: `golang:1.24-alpine` (build), `alpine:3.20` (runtime).

---

## Reporting a Vulnerability

If you discover a security issue in this repository, please open a [GitHub Issue](../../issues)
marked **[Security]**, or contact the maintainer directly before public disclosure.
