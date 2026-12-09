# Security Policy

## Supported Versions

Only the current v2 architecture (`master` branch and v2.x tags) of **PiTiao (批条)** receives security fixes. Legacy v1 scripts (plaintext Telegram passphrase replies / timed global `gpg-agent` unlock) are deprecated and unsupported.

## Security Model & Boundaries

`PiTiao` is designed around explicit trust boundaries:

1. **Trusted Keyring Host**: Runs `pitiao` and holds the encrypted `~/.gnupg` keyring. Private keys never leave this host.
2. **Untrusted Agent / Container / Remote Client**: Holds zero private keys and accesses only:
   - The gated `ssh-agent.sock` (protocol-level proxy blocking key mutation and gating every `SSH_AGENTC_SIGN_REQUEST`), and/or
   - The authenticated RPC endpoint (`rpc.sock` locally, or TLS 1.3 + Bearer token on private LAN/Tailscale interfaces only).
3. **Human Approval Path**:
   - Telegram Bot API carries **only** non-secret metadata (slip ID, requester, SSH user/service or GPG payload SHA-256/preview) and a one-time Mini App button.
   - Passphrases are entered inside the Telegram Mini App WebView and sent **directly over HTTPS** to the gateway host (`PUBLIC_BASE_URL`), validated with Telegram `initData` HMAC-SHA256, 5-minute `auth_date` anti-replay window, exact `user.id`, 256-bit per-request token, and a 3-strike lockout.
   - Immediately after each single signature, `pitiao` invokes `CLEAR_PASSPHRASE --mode=normal <keygrip>`.

## Deployment Hardening Requirements

- **Never expose `RPC_TCP_LISTEN_ADDR` (e.g., `:10444`) to the public Internet**; bind exclusively to private LAN or Tailscale interfaces.
- **Never mount `~/.gnupg`, `~/.ssh`, or the real `S.gpg-agent.ssh` into an agent container.**
- Keep `~/.config/pitiao/env` and `client.env` at mode `0600` inside `0700` directories.
- Use a **dedicated Telegram bot token** separate from other polling bots.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report privately via **GitHub Private Vulnerability Reporting** (`Security` → `Advisories` → `Report a vulnerability`) with:
- Affected component and commit hash
- Reproduction steps or proof-of-concept (using synthetic keys/tokens only)
- Impact assessment and suggested remediation (if available)

We aim to acknowledge reports within 72 hours and publish coordinated fixes promptly.
