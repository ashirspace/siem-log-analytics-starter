# Application JSON collector

Create an **Application JSON** source in the Sources page. Store its one-time key in a
root-readable environment file (`chmod 600`); do not place it in application source or
shell history.

```bash
export SIEM_ENDPOINT=https://siem.company.internal/api/v1/logs
read -rsp "Source API key: " SIEM_API_KEY && export SIEM_API_KEY
./curl-test.sh
```

Applications should POST an object or use `/api/v1/logs/bulk` for batches. Retry HTTP
429 and 5xx responses with exponential backoff. A `202` means JetStream durably accepted
the event.
