# Arch Repo Signing & Direct-Open Operations Guide

This guide documents PiTiao's Arch Linux package repository signing pipeline, group-chat direct approval flow, optional 1-click `/repo` entry, and troubleshooting runbook.

---

## 1. End-to-End Architecture

PiTiao supports two complementary ways to trigger Arch Repo signing (`repo_publish`):

1. **RPC / Scheduled / CLI Trigger (`approve-repo` or `/publish`)**:
   - Caller invokes `POST /v1/repo/request` (over local Unix socket or LAN/Tailscale TLS 1.3 RPC) and awaits `GET /v1/wait?id=<id>`.
   - PiTiao scans `REPO_INCOMING_DIR`, deduplicates older versions per `(pkgname, target-arch)` via `vercmp`, and posts an approval card to `TELEGRAM_CHAT_ID` (and optional `TELEGRAM_MESSAGE_THREAD_ID` in forum supergroups).
   - **Group-chat button**: Because Telegram Bot API forbids `web_app` inline buttons in group chats (`BUTTON_TYPE_INVALID`), PiTiao sends a direct HTTPS URL button (`https://<PUBLIC_BASE_URL>/app?id=<id>&t=<token>`). Clicking it opens the approval page directly in Telegram's in-app browser with zero DM hops and no BotFather Main Mini App requirement.
   - **Private-chat button**: Uses a native Telegram Mini App `web_app` button.
   - **Timeout retry**: Expired approval cards attach a `🔄 重试` (`retry:<reqID>`) callback button so the operator can re-issue a fresh approval slip in one tap.

2. **Optional 1-Click Direct Entry (`GET /repo?k=<REPO_ENTRY_KEY>`)**:
   - Designed for CI / build notification bots (e.g. a separate notification bot or webhook receiver) that want to attach a **never-expiring 1-click URL button** without creating a short-lived slip at build time or relaying through a second bot.
   - **Fail-closed by default**: When `REPO_ENTRY_KEY` is unset, `GET /repo` and `POST /api/repo/open` return `404`.
   - When `REPO_ENTRY_KEY` is configured (recommended: `openssl rand -base64 32 | tr '+/' '-_' | tr -d '='`):
     1. Operator clicks `https://<PUBLIC_BASE_URL>/repo?k=<REPO_ENTRY_KEY>` in the notification message.
     2. `GET /repo` validates `k` in constant time (wrong/missing key returns `404`), serves `web/app.html`, and immediately strips `?k=...` from the browser URL bar via `history.replaceState`.
     3. The page calls `POST /api/repo/open` with `{key}`. PiTiao scans `REPO_INCOMING_DIR` live:
        - If empty → renders a clean `"no pending packages"` notice without showing the password form.
        - If non-empty → reuses an existing pending `direct-web` request for the same package batch digest (if >30s TTL remaining) or creates a new one **without posting a duplicate Telegram card**.
     4. When signing completes (or fails), because no card message was posted (`messageID == 0`), PiTiao sends a single concise completion/error message to `TELEGRAM_CHAT_ID` (and `TELEGRAM_MESSAGE_THREAD_ID`).

---

## 2. Passphrase Verification & Async Publish State Machine

Signing multiple packages, running `repo-add -R`, and syncing via `rclone` can take tens of seconds to several minutes. To avoid blocking the mobile browser while never falsely reporting success on a typo:

1. `POST /api/approve` transitions the request `pending -> running` (`beginExecution()`). Once `running`, the approval timeout timer (`expireIfPending`) will **not** cancel an in-flight publish.
2. **Synchronous GPG passphrase check (`verifyGPGPassphrase`)**:
   - Clears `gpg-agent` cache, performs a fast detached-sign probe (~150ms) with `--pinentry-mode loopback --passphrase-fd 0`, and immediately clears the cache again.
   - On wrong passphrase:
     - Returns `HTTP 401` (`retryable: true`) with remaining attempt count; the user can immediately re-enter the passphrase in place.
     - For `direct-web` requests, 5 consecutive wrong passphrases trigger a **10-minute cooldown** (`HTTP 429`) across `/api/repo/open` to block brute-force retries across newly opened requests.
3. **Immediate UI acknowledgment + Async publish**:
   - Once the passphrase verifies, `POST /api/approve` immediately returns `HTTP 200` so the user can close the page right away.
   - A background goroutine runs `signAndPublishRepo`: isolated `0700` staging copy → SHA-256 verification → `gpg --detach-sign` (cache cleared immediately before & after) → atomic move into `REPO_ROOT` → `repo-add -R` → `rclone sync` (only touched non-empty architectures).
   - The goroutine **always** calls `req.finalize(...)` on both success and failure so RPC callers (`approve-repo`) never hang, wipes sensitive buffers, and updates the Telegram card (or posts the final summary for `direct-web`).

---

## 3. Multi-Bot & Group Chat Operations

- **Dedicated Bot Token**: Always run PiTiao with its own Telegram Bot token. Never share a token with Home Assistant, notification relays, or AI chat bots (prevents `409 Conflict`).
- **Shared Group Etiquette**: PiTiao handles `/start`, `/status`, `/publish`, and `/lock` only, and silently ignores unknown `/commands` so other bots in the same group can process their own commands without collision.
- **Anonymous Group Admins**: In private operator groups where Telegram's anonymous admin mode is enabled (`sender_chat.id == chat.id == TELEGRAM_CHAT_ID`), PiTiao authorizes admin commands from the group identity while still requiring the GPG passphrase over HTTPS to approve any signing action.

---

## 4. Verification & Troubleshooting

```bash
# Run full unit test suite (state machine, GPG fail-closed, direct /repo, async publish)
go test -v ./...

# Build and deploy (systemd --user example)
go build -o pitiao .
systemctl --user stop pitiao.service
cp pitiao ~/.local/bin/pitiao
systemctl --user start pitiao.service

# Check logs & public HTTPS reachability
journalctl --user -u pitiao.service -n 50 --no-pager
curl -sS -o /dev/null -w 'HTTP=%{http_code} TLS=%{ssl_verify_result}\n' https://<PUBLIC_BASE_URL>/app
```

| Symptom | Likely Cause | Fix |
|---|---|---|
| `GET /repo?k=...` returns `404` | `REPO_ENTRY_KEY` unset or mismatched | Verify `REPO_ENTRY_KEY` in `~/.config/pitiao/env` matches the button URL query parameter and restart `pitiao.service` |
| `POST /api/approve` fails with GPG error (not wrong password) | `gpg-agent` missing loopback pinentry or wrong subkey ID | Ensure `allow-loopback-pinentry` & `allow-preset-passphrase` are in `~/.gnupg/gpg-agent.conf`, run `gpgconf --reload gpg-agent`, and verify `GPG_SIGN_KEY_ID` via `gpg --list-secret-keys --keyid-format long` |
| `another process is already polling this bot` | Second `pitiao` instance running with the same token | Stop the duplicate process; `pitiao` uses an exclusive `flock` per token hash |
| Group commands (`/status`, `/publish`) ignored | Group ID mismatch or bot privacy mode | Check `TELEGRAM_CHAT_ID` (negative supergroup ID) and confirm `@bot` is in the group |
