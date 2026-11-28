# Contributing to HomeCA

English | [日本語](docs/CONTRIBUTING_jp.md)

Thank you for your interest in contributing! This document provides guidelines for contributing to
HomeCA.

## Quick Start Workflow

1. **Fork and Clone**: Fork the repository and clone it to your local machine
   ```bash
   git clone https://github.com/YOUR_USERNAME/homeca.git
   cd homeca
   ```

2. **Create Branch**: Use the naming convention below
   ```bash
   git checkout -b feature/YOUR_DESCRIPTION
   ```

3. **Implement Changes**: Edit code, add tests, and update documentation

4. **Verify Quality**: Run all checks locally
   ```bash
   gofmt -l .        # must print nothing
   go vet ./...
   go test ./...
   ```

5. **Commit**: Follow [Conventional Commits](https://www.conventionalcommits.org/)
   ```bash
   git commit -m "feat: add tls-alpn-01 challenge"
   ```

6. **Push & Create PR**: Push your branch and open a pull request on GitHub

## Contribution Types

- **Bug Fixes**: Reference Issues, include test cases, detail the fix in the PR description
- **New Features**: Propose via Issues first (new challenge types, UI features), include tests and docs
- **Documentation**: Improve clarity, add examples, fix typos, improve translations
- **Code Quality**: Refactor, optimize, improve test coverage

## Development Environment

### Requirements

- Go 1.24 or higher
- Docker (for the container build and manual testing)
- Git
- Optional for end-to-end tests: `certbot`, `openssl`

### Setup

```bash
go build ./cmd/...
go test ./...
```

To try a local CA without Docker, see the "Manual end-to-end test" section below.

## Code Standards

### Go

- **Formatter**: `gofmt` (CI fails on unformatted files)
- **Linter**: `go vet ./...`
- **Dependencies**: standard library only. Adding a third-party module needs an Issue first,
  because every dependency becomes part of the CA's trusted code
- **Errors shown to users** (CLI, web UI, ACME `detail`) are written in Japanese; log keys in English

### Security rules

- Never write the root CA private key unencrypted, and never load it in `caserver`
- Never store private keys generated for leaf certificates
- Every new endpoint that changes state must be behind admin auth + CSRF, or be ACME with JWS
- Certificates must stay within the name constraints of the intermediate and root CA
- Do not add outbound network access beyond ACME validation

### Markdown

- Maximum 100 characters per line where practical
- Keep English and Japanese (`docs/*_jp.md`) documents in sync

### Language

- **Primary**: English for documentation; code comments may be Japanese
- **Secondary**: Japanese translations for key documents

## Git Workflow & Branch Strategy

### Branch Naming Convention

```
feature/[DESCRIPTION]    # New features
fix/[DESCRIPTION]        # Bug fixes
docs/[DESCRIPTION]       # Documentation updates
refactor/[DESCRIPTION]   # Code refactoring
test/[DESCRIPTION]       # Test additions/improvements
chore/[DESCRIPTION]      # Build, dependencies, etc.
```

### Commit Message Format

Follow [Conventional Commits](https://www.conventionalcommits.org/):

```
{feat|fix|docs|style|refactor|test|chore}: Brief description

Optional body explaining why, what, and how to verify.
```

## PR Checklist Requirements

- [ ] Branch is up to date with `main`
- [ ] No merge conflicts
- [ ] All tests passing: `go test ./...`
- [ ] Formatting and vet passed: `gofmt -l .` prints nothing, `go vet ./...`
- [ ] Documentation updated (README, `docs/README_jp.md`)
- [ ] CHANGELOG.md updated in the Unreleased section
- [ ] Commit messages follow Conventional Commits
- [ ] PR description references related Issues

## Testing

- Write tests for new functionality next to the code (`*_test.go`)
- Unit tests must not need Docker, network access or a real root CA
- Run tests: `go test ./...`

### Manual end-to-end test

```bash
export ROOTCA_PASSPHRASE='test passphrase 123'
go build -o bin/ ./cmd/...
bin/rootca init -dir /tmp/hc/root
bin/rootca intermediate -dir /tmp/hc/root -out /tmp/hc/data/ca -http-url http://127.0.0.1:8080
CA_DATA_DIR=/tmp/hc/data CA_HOSTNAMES=127.0.0.1 ADMIN_PASSWORD=test-password-123 bin/caserver
```

Then point certbot at `https://127.0.0.1:8443/acme/directory` with
`REQUESTS_CA_BUNDLE=/tmp/hc/data/ca/root.crt` (needs a host name that resolves to 127.0.0.1 and is
allowed by `ACME_ALLOWED_DOMAINS`).

## Code Review Process

1. Request reviewers when submitting a PR
2. Address review comments promptly
3. Re-request review after making changes
4. Ensure all conversations are resolved before merging

## Support & Questions

- **Issues**: Bug reports and feature requests
- **Security**: see [SECURITY.md](SECURITY.md)

## License

By contributing to this project, you agree that your contributions will be licensed under the MIT License.
