# Security Policy

## Supported Versions

Only the current v2 architecture (`master` branch and v2.x tags) of **PiTiao (批条)** receives security fixes. Legacy v1 scripts (plaintext Telegram passphrase replies / timed global `gpg-agent` unlock) are deprecated and unsupported.

## Security Model & Trust Boundaries

`PiTiao` is designed around explicit trust boundaries:

1. **Trusted Keyring Host**: Runs `pitiao` and holds the encrypted `~/.gnupg` keyring. Private keys never leave this host. All `gpg-agent` cache/sign/reload operations are serialized under a single process mutex (`signMu`), with mandatory pre-sign and post-sign `CLEAR_PASSPHRASE --mode=normal <keygrip>` verification (fail-closed if cache clearing fails).
2. **Untrusted Agent / Container / Remote Client**: Holds zero private keys and accesses only:
   - The gated `ssh-agent.sock` (`0600` inside a UID-verified `0700` directory; rejects key mutation and strictly validates RFC 4252 §7 / `SSHSIG` payloads and authorized `key_blob` membership), and/or
   - The authenticated RPC endpoint (`rpc.sock` locally, or TLS 1.3 + exact `Bearer <token>` on private LAN/Tailscale interfaces only).
3. **Human Approval Path & Client TCB**:
   - Telegram Bot API carries **only** non-secret metadata (slip ID, requester, SSH user/service or GPG payload SHA-256/preview) and a one-time Mini App button.
   - Passphrases are entered inside the Telegram Mini App WebView and submitted directly over HTTPS to `PUBLIC_BASE_URL` (never sent to Telegram Bot API or stored in chat history). Note that the mobile Telegram WebView and `https://telegram.org/js/telegram-web-app.js` remain part of the Mini App client TCB; operators who also use OS password managers (e.g., iCloud Keychain / 1Password) benefit from standard `current-password` autofill at their own discretion.
   - Every Mini App API call validates Telegram `initData` HMAC-SHA256, 5-minute `auth_date` anti-replay window, exact `user.id`, 256-bit per-request token, and a 3-strike lockout.

## Deployment Hardening Requirements

- **Never expose `RPC_TCP_LISTEN_ADDR` (e.g., `:10444`) to the public Internet**; bind exclusively to private LAN or Tailscale interfaces.
- **Never mount `~/.gnupg`, `~/.ssh`, or the real `S.gpg-agent.ssh` into an agent container.**
- Keep `~/.config/pitiao/env` and `client.env` at mode `0600` inside `0700` directories.
- Use a **dedicated Telegram bot token** separate from other polling bots.
- For maximum isolation against same-UID host processes during the brief single-sign window, you may run `pitiao` with a dedicated `GNUPGHOME` and isolated `gpg-agent`.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report privately via **GitHub Private Vulnerability Reporting** (`Security` → `Advisories` → `Report a vulnerability`) with:
- Affected component and commit hash
- Reproduction steps or proof-of-concept (using synthetic keys/tokens only)
- Impact assessment and suggested remediation (if available)

We aim to acknowledge reports within 72 hours and publish coordinated fixes promptly.
