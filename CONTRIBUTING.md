# Contributing to PiTiao (批条)

Thank you for contributing! **PiTiao** prioritizes **minimal complexity, zero third-party dependencies, and verifiable cryptographic/protocol boundaries**.

## Development Principles

- **Zero third-party dependencies**: Keep the Go gateway on the Go standard library (`CGO_ENABLED=0`) and client scripts on the Python 3 standard library.
- **Fail closed**: Reject malformed frames, invalid signatures, expired `initData`, or mismatched SHA-256 hashes explicitly—never swallow errors silently.
- **Zero private data in commits**: Never commit real domains, private LAN/Tailscale IPs, personal home paths, GPG keygrips, or bot tokens.

## Local Setup & Offline Verification

No Telegram bot, TLS certificate, or live GPG keyring is required to run the full test suite:

```bash
git clone https://github.com/comicchang/pitiao.git
cd pitiao

# Run full offline gate: go vet, go test -race, python protocol tests, repo guardrails, and static build
make check
```

Individual targets:
- `make test-go` — `go vet ./...` and `go test -count=1 -v -race ./...`
- `make test-py` — `py_compile` and OpenSSH Agent / Git `--status-fd` protocol tests (`scripts/test_clients.py`)
- `make test-guardrails` — sanitization scan, tracked binary allowlist, SVG XML validation, and markdown link check
- `make build` — static binary build (`CGO_ENABLED=0`)

## Submitting Pull Requests

1. Fork the repository and create a focused branch from `master`.
2. Add or update unit/protocol tests covering your change.
3. Ensure `make check` exits with status `0` in a clean environment without `.env` or `~/.config/pitiao/`.
4. Complete the Pull Request template and paste your verification command outputs.

## License

By contributing, you agree that your contributions will be licensed under the [MIT License](LICENSE).
