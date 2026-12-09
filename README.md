# openclaw-secure-gateway

[![CI](https://github.com/comicchang/openclaw-secure-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/comicchang/openclaw-secure-gateway/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Zero-key-exposure SSH & GPG signing gateway with Telegram Mini App (direct-HTTPS) human-in-the-loop approval.**

Let AI coding agents, containers, or remote developer machines perform SSH logins, `git push`, `git commit -S`, `git tag -s`, and GPG artifact signing **without ever touching your private keys or leaving your `gpg-agent` unlocked** — and without configuring SSH Certificate Authorities on every target server.

---

## Architecture

```text
Untrusted Agent / Container / Remote Laptop (NO private keys)
  │
  ├─ SSH_AUTH_SOCK (local gated unix socket or remote-ssh-agent over LAN/Tailscale TLS 1.3)
  │    • REQUEST_IDENTITIES (11) ──► returns public key(s) immediately
  │    • SIGN_REQUEST (13)       ──► pauses until human approves single signature
  │    • All mutation opcodes    ──► SSH_AGENT_FAILURE (5)
  │
  └─ remote-gpg-sign (CLI or `git config gpg.program`)
       • Sends payload SHA-256 + preview ──► pauses until human approves
                │
                ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                    openclaw-secure-gateway (Trusted Host)               │
│                                                                         │
│  1. Sends Telegram approval card (user, service, SHA-256, preview)      │
│  2. Human opens Telegram Mini App ──► direct HTTPS to gateway (:9443)   │
│     • Verifies Telegram initData HMAC-SHA256 + 5m anti-replay + user.id │
│     • Passphrase goes ONLY over direct TLS to your host (NEVER Telegram)│
│  3. Single-shot unlock via gpg-agent (`PRESET_PASSPHRASE` / loopback)   │
│     • Signs exact approved payload / SSH challenge (TOCTOU SHA-256 chk) │
│     • Immediately runs `CLEAR_PASSPHRASE --mode=normal <keygrip>`       │
│  4. Returns only the signature blob to the waiting agent                │
└─────────────────────────────────────────────────────────────────────────┘
```

## Security Properties

- **Private keys never leave the trusted host**: Agents and remote machines hold zero `.gnupg` or `.ssh` private key material.
- **Passphrases never touch Telegram**: Telegram only delivers the approval card and inline WebApp button. The passphrase is submitted directly from the Telegram Mini App WebView over HTTPS to your own host's TLS server.
- **Strict identity & replay protection**: Every Mini App API call validates Telegram's HMAC-SHA256 `initData`, enforces a 5-minute `auth_date` window, verifies exact `user.id`, requires a per-request 256-bit random token, and locks out after 3 failed passphrase attempts.
- **No persistent unlock window**: Signing uses GPG's signing subkey (`[S]`) or SSH authentication subkey (`[A]` via `S.gpg-agent.ssh`) for the single approved request and immediately clears the keygrip cache (`CLEAR_PASSPHRASE --mode=normal`), even on GPG 2.4+.
- **No SSH CA or target-server changes**: Reuses your existing GPG `[A]` SSH key (`S.gpg-agent.ssh`) through a protocol-level `SSH_AUTH_SOCK` signing proxy. Every server that already trusts your SSH public key works out of the box.
- **Zero third-party Go or Python dependencies**: The gateway binary uses pure Go standard library (`CGO_ENABLED=0`), and all client scripts use pure Python 3 standard library.

---

## Prerequisites (Trusted Host)

1. **GnuPG with SSH support enabled**:
   Add to `~/.gnupg/gpg-agent.conf`:
   ```conf
   enable-ssh-support
   allow-preset-passphrase
   ```
   Then reload:
   ```bash
   gpgconf --reload gpg-agent
   ```
2. **Find your subkey ID & keygrips**:
   ```bash
   gpg --list-secret-keys --with-keygrip
   ```
   - `GPG_SIGN_KEY_ID`: Signing subkey `[S]` ID with trailing `!` (e.g., `0123456789ABCDEF!`)
   - `GPG_SIGN_KEYGRIP`: 40-char keygrip of the `[S]` subkey
   - `GPG_SSH_KEYGRIP`: 40-char keygrip of the `[A]` SSH authentication subkey
3. **A dedicated Telegram Bot** (created via `@BotFather`) and your numeric Telegram User ID.
   - Use a separate bot token from any other polling bot to avoid `getUpdates` 409 conflicts.
4. **A valid HTTPS endpoint & TLS certificate** (required by Telegram Mini Apps, e.g., via `acme.sh` / Let's Encrypt).

---

## Quick Start (Host `systemd --user`)

```bash
git clone https://github.com/comicchang/openclaw-secure-gateway.git
cd openclaw-secure-gateway

# 1. Build & install binary + client scripts
go build -trimpath -ldflags="-s -w" -o ~/.local/bin/openclaw-secure-gateway .
install -m 755 scripts/remote-ssh-agent scripts/remote-gpg-sign scripts/approve-repo ~/.local/bin/

# 2. Configure secrets (0600)
install -d -m 700 ~/.config/openclaw-secure-gateway
cp .env.example ~/.config/openclaw-secure-gateway/env
chmod 600 ~/.config/openclaw-secure-gateway/env
$EDITOR ~/.config/openclaw-secure-gateway/env

# 3. Install & start systemd user unit
install -d ~/.config/systemd/user
cp systemd/openclaw-secure-gateway.service ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now openclaw-secure-gateway.service
systemctl --user status openclaw-secure-gateway.service
```

Verify health:
```bash
curl --unix-socket "$XDG_RUNTIME_DIR/openclaw-secure-gateway/rpc.sock" http://localhost/healthz
```

---

## Usage

### 1. Local Container / Same-Host Agent

Point the agent to the gateway's gated Unix sockets (see [`docker-compose.yaml.example`](docker-compose.yaml.example)):

```bash
export SSH_AUTH_SOCK="$XDG_RUNTIME_DIR/openclaw-secure-gateway/ssh-agent.sock"
ssh-add -L          # Lists your GPG [A] public key immediately (no prompt)
ssh user@server     # Sends Telegram Mini App approval card for this single login
```

### 2. Remote Machines (LAN / Tailscale)

On the gateway host, enable TLS 1.3 RPC on private interfaces only (never expose `10444` to the public Internet):
```env
RPC_TCP_LISTEN_ADDR=192.168.1.10:10444,100.64.0.10:10444
RPC_SHARED_TOKEN=<output of `openssl rand -hex 32`>
```

On any remote laptop or server (macOS / Linux), create `~/.config/openclaw-secure-gateway/client.env` (`chmod 600`):
```env
GATEWAY_URL=https://sign.example.com:10444
# Optional: connect directly to a LAN/Tailscale IP while verifying TLS SNI for sign.example.com
GATEWAY_HOST=192.168.1.10
GATEWAY_TOKEN=<same RPC_SHARED_TOKEN>
```

#### Gated SSH & `git push`
```bash
# List available public keys from the gateway
remote-ssh-agent --list

# One-shot gated SSH or git push
remote-ssh-agent -- ssh user@server hostname
remote-ssh-agent -- git push origin main

# Or run as a local SSH_AUTH_SOCK proxy
remote-ssh-agent --socket /tmp/gw-ssh.sock
```

#### Gated `git commit -S` & `git tag -s`
```bash
git config --global gpg.program /path/to/remote-gpg-sign
git commit -S -m "Signed without local private keys"
git tag -s v2.0.0 -m "Release v2.0.0"
```
Read-only GPG operations (`--verify`, `--list-keys`, `--version`) are automatically passed through to local `gpg`, so `git log --show-signature` continues to work.

#### Generic GPG Artifact Signing
```bash
remote-gpg-sign --mode detach-armor --label release.tar.gz --reason "Release v2.0" \
  --in release.tar.gz --out release.tar.gz.asc
```

### 3. Optional Arch Linux Package Repository Pipeline

If `REPO_INCOMING_DIR` and `REPO_ROOT` are configured, the gateway can also watch incoming `.pkg.tar.zst` builds (waiting for `.syncthing.*` temp files to settle) and push a Telegram Mini App approval card that verifies every package's SHA-256 against TOCTOU tampering, signs packages and `repo-add` DBs, and optionally runs `rclone sync`. Trigger manually anytime via `approve-repo` or `/publish` in Telegram.

---

## Telegram Bot Commands

| Command | Action |
|---|---|
| `/status` | Show active pending approval count (and queued Arch packages if enabled) |
| `/publish` | Trigger Arch Repo signing approval card (when `REPO_INCOMING_DIR` is configured) |
| `/lock` | Emergency kill-switch: cancel all pending requests and reload `gpg-agent` |

---

## Development & Tests

```bash
go vet ./...
go test -v -race ./...
python3 -m py_compile scripts/remote-ssh-agent scripts/remote-gpg-sign scripts/approve-repo
python3 scripts/test_clients.py -v
```

## License

[MIT](LICENSE)
