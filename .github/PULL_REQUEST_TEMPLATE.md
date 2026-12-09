## Summary

<!-- Briefly describe what this PR changes and why. -->

## Change Category

- [ ] Gateway core (Go)
- [ ] Remote client scripts (`scripts/`)
- [ ] Telegram Mini App (`web/app.html`)
- [ ] Documentation / Visual assets
- [ ] CI / Build / Packaging

## Security & Sanitization Checklist

- [ ] Zero third-party Go or Python dependencies introduced
- [ ] No passphrases, private keys, real domains, private IPs, or personal paths committed
- [ ] No new tracked binary files outside `BINARY_ALLOWLIST` in `scripts/test_repo_guardrails.py`
- [ ] Trust boundaries preserved (agents never access `.gnupg` or real `S.gpg-agent.ssh`)
- [ ] (Optional) Confirmed my AI agent still has zero access to `~/.gnupg` and is politely knocking for a PiTiao slip

## Verification

Paste the exact offline command(s) and raw pass summary:

```bash
make check
```

```text
# Paste output summary here
```
