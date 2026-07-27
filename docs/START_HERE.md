# Start here: ABP SIEM production pilot

This branch implements the focused pilot: source-authenticated HTTP ingestion, NATS
JetStream buffering, parse/normalize/redact/deduplicate/detect processing, 72-hour MySQL
hot storage, durable alerts/evidence, authenticated Socket.IO, and a reliable n8n outbox.

Manager workflow:

```bash
cp .env.production.example .env.production
./scripts/siemctl init
nano .env.production
sudo ./scripts/siemctl install
sudo ./scripts/siemctl start
sudo ./scripts/siemctl test
```

Open `PUBLIC_BASE_URL`, sign in with the configured bootstrap administrator, and use
**Sources** to create the first source. The plaintext source key is shown once.

If a connection breaks:

```bash
sudo ./scripts/siemctl status
sudo ./scripts/siemctl doctor
sudo ./scripts/siemctl reconnect
```

Read [MANAGER_DEPLOYMENT.md](MANAGER_DEPLOYMENT.md) before installation and
[SECURITY_CHECKLIST.md](SECURITY_CHECKLIST.md) before sign-off.
