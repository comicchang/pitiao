<p align="center">
  <img src="docs/assets/pitiao-banner.png" alt="PiTiao Hero Banner" width="100%" />
</p>

<h1 align="center">PiTiao · 批条</h1>

<p align="center">
  <strong>Human-Approved Signing Slips for AI Agents &amp; Remote Hosts · Zero Private Keys Exposed</strong>
</p>

<p align="center">
  <a href="https://github.com/comicchang/pitiao/actions/workflows/ci.yml"><img src="https://github.com/comicchang/pitiao/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-34d399.svg" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/Go-1.23%20Stdlib%20Only-38bdf8.svg" alt="Go 1.23 Stdlib" />
  <img src="https://img.shields.io/badge/Clients-Python%203%20Stdlib-38bdf8.svg" alt="Python 3 Stdlib" />
  <img src="https://img.shields.io/badge/SSH-Gated%20SSH__AUTH__SOCK-ef4444.svg" alt="Gated SSH_AUTH_SOCK" />
  <img src="https://img.shields.io/badge/Key%20Cache-0s%20Post--Sign-10b981.svg" alt="Zero Key Cache" />
</p>

<p align="center">
  <strong>English</strong> · <a href="README.zh-CN.md">简体中文</a>
</p>

<p align="center">
  <a href="#visual-architecture--security-profile">Architecture</a> ·
  <a href="#engineering--security-highlights">Highlights</a> ·
  <a href="#repository-layout">Layout</a> ·
  <a href="#quickstart-3-minute-offline-verification">3-Min Quickstart</a> ·
  <a href="#production-deployment">Deployment</a> ·
  <a href="#documentation-map">Docs</a>
</p>

---

**PiTiao (批条 — literally "approval slip")** lets AI coding agents, sandboxed containers, and remote laptops run `ssh`, `git push`, `git commit -S`, `git tag -s`, and GPG artifact signing **without ever holding private keys or leaving `gpg-agent` unlocked** — and without deploying SSH Certificate Authorities on target servers.

> **Security & Evidence Discipline**: Passphrases are submitted exclusively from the Telegram Mini App WebView over direct HTTPS to your own gateway host and **never** pass through Telegram bot messages. All diagrams, tests, and example configurations in this repository are 100% synthetic with zero private telemetry or secrets.

---

## Visual Architecture & Security Profile

<p align="center">
  <img src="docs/assets/architecture-overview.svg" alt="PiTiao architecture overview" width="100%" />
</p>

<p align="center">
  <img src="docs/assets/security-and-profile.svg" alt="PiTiao security hardening profile" width="100%" />
</p>

---

## Engineering & Security Highlights

| Dimension | Verified Capability | Authoritative Source |
|---|---|---|
| **Zero-Key Agents** | Untrusted containers & remote laptops hold zero `.gnupg` or `.ssh` private key material | [`docker-compose.yaml.example`](docker-compose.yaml.example), [`scripts/remote-ssh-agent`](scripts/remote-ssh-agent) |
| **Direct-HTTPS Slip** | Telegram Mini App verifies `initData` HMAC-SHA256 + 5m anti-replay + exact `user.id` + 256-bit one-time token + 3-strike lock | [`auth.go`](auth.go), [`approval.go`](approval.go), [`web/app.html`](web/app.html) |
| **Gated `SSH_AUTH_SOCK`** | Parses RFC 4252 §7 & `SSHSIG`, gates every `SIGN_REQUEST (13)`, blocks key mutation (`FAILURE 5`), reuses GPG `[A]` subkey with zero target-server CA changes | [`ssh_agent.go`](ssh_agent.go), [`scripts/remote-ssh-agent`](scripts/remote-ssh-agent) |
| **Zero Post-Sign Cache** | Immediately runs `CLEAR_PASSPHRASE --mode=normal <keygrip>` after every signature (verified on GPG 2.4+) | [`gpg_sign.go`](gpg_sign.go), [`ssh_agent.go`](ssh_agent.go) |
| **Native `git commit -S`** | `remote-gpg-sign` acts as `git config gpg.program`, extracts commit/tag summaries, emits `[GNUPG:] SIG_CREATED`, delegates `--verify` to local `gpg` | [`scripts/remote-gpg-sign`](scripts/remote-gpg-sign), [`scripts/test_clients.py`](scripts/test_clients.py) |
| **TOCTOU Integrity** | Re-hashes approved payloads and optional Arch `.pkg.tar.zst` batches right before signing | [`gpg_sign.go`](gpg_sign.go), [`main_test.go`](main_test.go) |
| **Zero 3rd-Party Deps** | Pure Go 1.23 stdlib static binary (`CGO_ENABLED=0`) + pure Python 3 stdlib clients | [`go.mod`](go.mod), [`Makefile`](Makefile) |
| **Offline Guardrails** | Automated sanitization regexes, tracked binary allowlist, SVG XML validation, and markdown link checks | [`scripts/test_repo_guardrails.py`](scripts/test_repo_guardrails.py) |

---

## Repository Layout

Single-binary Go gateway at root with strict trust-boundary separation:

```text
.
├── main.go                     # HTTP/TLS 1.3 RPC, Mini App server, cert hot-reload, bot loop
├── auth.go                     # Telegram Mini App initData HMAC-SHA256 + anti-replay validator
├── approval.go                 # One-time token approval slip state machine & 3-strike lockout
├── ssh_agent.go                # RFC 4252 §7 parser, local gated SSH_AUTH_SOCK, PRESET/CLEAR flow
├── gpg_sign.go                 # Loopback GPG signer + optional TOCTOU-checked Arch Repo pipeline
├── telegram.go                 # HTML-escaped Telegram approval slips & operator commands
├── main_test.go                # Go unit & race-checked approval flow tests
├── web/app.html                # Embedded Telegram Mini App UI (strict CSP, zero innerHTML XSS)
├── scripts/
│   ├── remote-ssh-agent        # Cross-platform gated SSH_AUTH_SOCK proxy (TLS SNI + proxy bypass)
│   ├── remote-gpg-sign         # Generic GPG signer + native `git config gpg.program` adapter
│   ├── approve-repo            # Optional Arch Repo sign & publish trigger
│   ├── test_clients.py         # Real Unix-socket OpenSSH Agent & Git --status-fd protocol tests
│   └── test_repo_guardrails.py # Sanitization, binary allowlist, SVG XML, and link checks
├── systemd/pitiao.service      # Hardened systemd --user unit template
├── docs/assets/                # Hero banner, social preview, and inline architecture/security SVGs
├── .github/                    # CI workflow, PR template, Issue forms, CODEOWNERS
├── Dockerfile                  # Multi-stage static Go build + minimal Debian runtime
├── docker-compose.yaml.example # Untrusted agent container mounting ONLY gated sockets
├── Makefile                    # Unified offline verification & install targets
└── .env.example                # Sanitized configuration template (zero real secrets)
```

---

## Quickstart: 3-Minute Offline Verification

No Telegram bot, TLS certificate, or live GPG keyring is needed to verify the entire repository locally:

```bash
git clone https://github.com/comicchang/pitiao.git
cd pitiao

# Runs: go vet, go test -race, python py_compile, SSH/Git protocol tests, repo guardrails, static build
make check
```

Prepare your local runtime config (kept outside Git; mode `0600`):

```bash
install -d -m 700 ~/.config/pitiao
cp .env.example ~/.config/pitiao/env
chmod 600 ~/.config/pitiao/env
```

---

## Production Deployment

### 1. Host Prerequisites (Trusted Keyring Host)

Enable SSH support, loopback pinentry, and preset-passphrase in `~/.gnupg/gpg-agent.conf`:

```conf
enable-ssh-support
allow-loopback-pinentry
allow-preset-passphrase
```

Reload `gpg-agent` and locate your signing (`[S]`) and SSH auth (`[A]`) subkey keygrips:

```bash
gpgconf --reload gpg-agent
gpg --list-secret-keys --with-keygrip
```

### 2. Install & Run via `systemd --user`

```bash
make install
install -d ~/.config/systemd/user
cp systemd/pitiao.service ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now pitiao.service

# Health check over local Unix RPC socket
curl --unix-socket "$XDG_RUNTIME_DIR/pitiao/rpc.sock" http://localhost/healthz
```

### 3. Local Agent / Container Usage

Mount **only** the gated runtime socket directory (never `~/.gnupg` or real `S.gpg-agent.ssh`; see [`docker-compose.yaml.example`](docker-compose.yaml.example)):

```bash
export SSH_AUTH_SOCK="$XDG_RUNTIME_DIR/pitiao/ssh-agent.sock"
ssh-add -L          # Lists your GPG [A] public key immediately
ssh user@server     # Sends Telegram Mini App approval slip for this single login
```

### 4. Remote Laptop / Dev Host Usage (LAN / Tailscale TLS 1.3)

On the gateway host, bind `RPC_TCP_LISTEN_ADDR` strictly to private interfaces (never the public Internet):

```env
RPC_TCP_LISTEN_ADDR=192.168.1.10:10444,100.64.0.10:10444
RPC_SHARED_TOKEN=<output of `openssl rand -hex 32`>
```

On the remote machine (macOS / Linux), create `~/.config/pitiao/client.env` (`chmod 600`):

```env
GATEWAY_URL=https://sign.example.com:10444
GATEWAY_HOST=192.168.1.10
GATEWAY_TOKEN=<same RPC_SHARED_TOKEN>
```

Use immediately — zero private keys on the laptop:

```bash
# List public keys served by PiTiao
remote-ssh-agent --list

# One-shot gated SSH login or git push
remote-ssh-agent -- ssh user@server hostname
remote-ssh-agent -- git push origin main

# Native signed Git commits & tags without local GPG private keys
git config --global gpg.program /path/to/remote-gpg-sign
git commit -S -m "Signed remotely via PiTiao"
git tag -s v2.0.0 -m "Release v2.0.0"

# Generic GPG detached signature (up to 256 KiB payload; sign SHA256SUMS for large archives)
remote-gpg-sign --mode detach-armor --label SHA256SUMS --reason "Release v2.0" \
  --in SHA256SUMS --out SHA256SUMS.asc
```

### 5. Telegram Bot Commands

| Command | Action |
|---|---|
| `/status` | Report pending approval slips (and queued Arch packages if enabled) |
| `/publish` | Trigger Arch Linux package repository signing & publishing (optional pipeline) |
| `/lock` | Emergency kill-switch: cancel all pending slips and reload `gpg-agent` |

---

## Documentation Map

- [`docs/repo-signing-ops.md`](docs/repo-signing-ops.md) — Arch Repo signing architecture, 1-click `/repo` direct-open flow, sync passphrase verification + async publish state machine, and troubleshooting runbook.


- **Chinese README**: [`README.zh-CN.md`](README.zh-CN.md)
- **Security Policy & Trust Boundaries**: [`SECURITY.md`](SECURITY.md)
- **Contributing & Dev Workflow**: [`CONTRIBUTING.md`](CONTRIBUTING.md)
- **Changelog**: [`CHANGELOG.md`](CHANGELOG.md)
- **Roadmap**: [`ROADMAP.md`](ROADMAP.md)
- **Code of Conduct**: [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md)
- **Configuration Reference**: [`.env.example`](.env.example)

---

## License & Security Disclaimer

Released under the [MIT License](LICENSE).

This software is provided "as is" without warranty of any kind. Operators are solely responsible for securing their trusted keyring host, TLS certificates, private RPC network exposure, and Telegram operator credentials. Never expose `RPC_TCP_LISTEN_ADDR` to untrusted networks and never mount raw `.gnupg` directories into untrusted agent containers.

<!-- Handing private keys to an AI agent is like giving house keys to a husky that just learned how door handles work. PiTiao exists so it politely rings the doorbell instead. -->
