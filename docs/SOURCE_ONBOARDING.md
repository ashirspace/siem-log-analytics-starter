# Source onboarding and key rotation

Source identity comes only from the API key. Callers cannot override tenant, source
name, type, or parser with headers. Keys contain 32 random bytes; MySQL stores only a
visible prefix and HMAC-SHA-256 hash using `API_KEY_HASH_SECRET`.

The supported management endpoints require a manager/admin JWT:

```text
POST   /api/v1/sources
GET    /api/v1/sources
GET    /api/v1/sources/:id
PATCH  /api/v1/sources/:id
POST   /api/v1/sources/:id/keys
POST   /api/v1/sources/:id/keys/rotate
DELETE /api/v1/sources/:id/keys/:keyId
POST   /api/v1/sources/:id/test
GET    /api/v1/sources/:id/config/fluent-bit
```

Rotation revokes all active keys for that source and returns one new plaintext key.
Update the collector secret, restart/reload Fluent Bit, send a test, and confirm
`lastSeenAt` advances. CLI rotation:

```bash
sudo ./scripts/siemctl rotate-source-key <source-uuid>
```
