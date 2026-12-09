# Changelog

All notable changes to **PiTiao (批条)** (formerly `openclaw-secure-gateway`) are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Changed
- Rebranded from `openclaw-secure-gateway` to **PiTiao (批条)** — reflecting its universal role as a human-approved signing slip gateway for any AI agent, container, or remote machine.
- Added vermilion-seal Hero Banner (`docs/assets/pitiao-banner.png`), Social Preview (`docs/assets/pitiao-social-preview.png`), and high-resolution inline architecture/security profile SVGs.
- Added bilingual documentation (`README.md` & `README.zh-CN.md`), unified `Makefile`, automated offline guardrails (`scripts/test_repo_guardrails.py`), and GitHub Pro governance templates.
- Client scripts (`remote-ssh-agent`, `remote-gpg-sign`, `approve-repo`) read `~/.config/pitiao/client.env` and `$XDG_RUNTIME_DIR/pitiao/rpc.sock` with automatic fallback to legacy `openclaw-secure-gateway` paths.

## [2.0.0] - 2026-12-09

### Added
- **Direct-HTTPS Telegram Mini App** (`web/app.html`) with HMAC-SHA256 `initData` verification, 5-minute replay window, 256-bit per-request token, strict CSP, and 3-strike lockout.
- **Protocol-level Gated `SSH_AUTH_SOCK` Proxy** (`ssh_agent.go`): serves `REQUEST_IDENTITIES`, gates `SIGN_REQUEST` (with RFC 4252 §7 & `SSHSIG` parsing), blocks all mutation opcodes, and reuses GPG's `[A]` SSH subkey without requiring SSH CAs on target servers.
- **Single-Shot Subkey Unlock + Immediate Cache Clear**: uses `PRESET_PASSPHRASE` / loopback `--passphrase-fd 0` followed immediately by `CLEAR_PASSPHRASE --mode=normal <keygrip>` (verified on GPG 2.4+).
- **Cross-Platform Pure-Python 3 Clients**: `remote-ssh-agent`, `remote-gpg-sign` (native `git config gpg.program` support), and `approve-repo`.
- Private LAN/Tailscale TLS 1.3 Bearer-authenticated RPC listener (`RPC_TCP_LISTEN_ADDR`) and hot-reloading TLS certificates.

### Removed
- Legacy v1 plaintext Telegram passphrase reply scripts (`scripts/gpg-ask`, `scripts/ssh-ask`, `scripts/entrypoint.sh`) and unsafe timed global unlock helpers.

## [1.0.0] - 2026-03-05

### Added
- Initial GPG/SSH approval bot prototype with local Unix socket RPC.
