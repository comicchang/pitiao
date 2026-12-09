# Roadmap

## Phase 1 · Core v2 Zero-Key Architecture — `Done`
- [x] Direct-HTTPS Telegram Mini App approval flow (`initData` HMAC-SHA256 + 5m anti-replay + 3-strike lock)
- [x] Protocol-level gated `SSH_AUTH_SOCK` proxy reusing GPG `[A]` SSH authentication subkeys
- [x] Immediate post-sign cache clearance (`CLEAR_PASSPHRASE --mode=normal`) verified on GPG 2.4+
- [x] Zero-dependency Python 3 remote clients (`remote-ssh-agent`, `remote-gpg-sign` with native `git gpg.program` support, `approve-repo`)
- [x] Private LAN/Tailscale TLS 1.3 RPC with SNI hostname verification and automatic proxy bypass
- [x] Optional Arch Linux package repository TOCTOU-verified signing & publishing pipeline

## Phase 2 · PiTiao Open-Source Polish & Hardening — `In Progress`
- [x] Rebrand to **PiTiao (批条)** with vermilion-seal Hero Banner, Social Preview, and inline architecture/security SVGs
- [x] Automated offline guardrails (sanitization, tracked binary allowlist, SVG XML, docs links)
- [x] Unified `Makefile`, GitHub Pro templates, and CI offline verification
- [ ] Structured JSON audit log sink (append-only approval/rejection slip log with zero secrets)
- [ ] Optional per-client Bearer tokens with scoped permissions (e.g., `ssh-only` vs `gpg-only` vs `repo-only`)

## Phase 3 · Ecosystem & Hardware Keys — `Planned`
- [ ] Optional YubiKey / smartcard touch-only mode (skip passphrase field when `gpg-agent` delegates to OpenPGP smartcard)
- [ ] Native `git` `gpg.format=ssh` (`SSHSIG`) signature workflow examples using `remote-ssh-agent`
- [ ] Multi-transport approval adapters (e.g., WebAuthn / Passkey standalone web approval alongside Telegram Mini App)
