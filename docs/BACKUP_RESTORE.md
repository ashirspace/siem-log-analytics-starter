# Backup and restore

Default backup includes long-lived configuration/investigation tables and n8n state, but
not `events_hot`. Use `--full` only when the temporary 72-hour event window is required.

```bash
sudo ./scripts/siemctl backup
sudo ./scripts/siemctl backup --full
sudo ./scripts/siemctl restore backups/abp-siem-<timestamp>.tar.gz
```

Set `BACKUP_PASSWORD` in the process environment to create an AES-256-CBC PBKDF2
encrypted `.enc` file. Store backups outside the SIEM server with company access
controls.

Quarterly restore test: deploy an isolated test stack, restore the file, verify users,
sources, rules, alerts/evidence and n8n configuration, run `doctor`, and record the
result. Never test a restore over the only production database.
