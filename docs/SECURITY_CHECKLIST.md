# Security checklist

- [ ] Company DNS and TLS certificate match `PUBLIC_BASE_URL`.
- [ ] `.env.production` is mode 0600 and excluded from Git.
- [ ] Database, JWT, API-key HMAC, NATS, n8n encryption, and webhook secrets are unique.
- [ ] Only ports 80/443 are reachable from client networks.
- [ ] MySQL, NATS monitoring, API, worker, retention, and n8n are not published.
- [ ] `ENABLE_LEGACY_API`, `ENABLE_TEST_GENERATOR`, `ENABLE_REPORTS`, and
      `ENABLE_INCIDENTS` are false.
- [ ] `ARCHIVE_PROVIDER=none`.
- [ ] CORS permits exactly the company dashboard origin.
- [ ] Source keys are stored in protected collector service files and rotated on exposure.
- [ ] n8n validates signature, timestamp, and event ID replay.
- [ ] Manager/analyst/viewer accounts follow least privilege.
- [ ] Backup files are encrypted and access-controlled.
- [ ] `siemctl doctor`, retention dry-run, tests, and release checklist pass.
