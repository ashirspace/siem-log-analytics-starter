# Sentinel Flow

Sentinel Flow is a Node.js SIEM application that receives website and application logs over HTTP, processes them through a durable pipeline, stores them in MySQL, evaluates detection rules, and displays the results in a React dashboard.

```text
External application backend
        |
        | HTTPS POST /api/ingest/:connectionId + x-api-key
        v
Sentinel Flow API
        |
        v
NATS JetStream
        |
        v
Worker: parse -> normalize -> redact -> detect
        |
        v
MySQL -> dashboard, alerts, Socket.IO, optional n8n
```

The external website pushes logs to Sentinel Flow. Sentinel Flow does not obtain private application logs simply by receiving a public website URL.

## Contents

- [Project structure](#project-structure)
- [Requirements](#requirements)
- [Recommended setup with Docker](#recommended-setup-with-docker)
- [Environment variables and configuration locations](#environment-variables-and-configuration-locations)
- [Run services without application containers](#run-services-without-application-containers)
- [Connect any hosted backend](#connect-any-hosted-backend)
- [Test ingestion manually](#test-ingestion-manually)
- [View logs and alerts](#view-logs-and-alerts)
- [Production deployment notes](#production-deployment-notes)
- [Troubleshooting](#troubleshooting)

## Project structure

Keep this directory structure when cloning or deploying the project because the npm workspaces and Docker builds use these paths:

```text
siem-log-analytics-starter/
├── apps/
│   ├── api/                    Express API, authentication, ingestion and Socket.IO
│   │   ├── src/
│   │   └── .env.example       Non-Docker API environment template
│   ├── dashboard/              React and Vite frontend
│   │   ├── src/
│   │   └── .env.example       Non-Docker frontend environment template
│   └── worker/                 Parsing, normalization, storage and detection pipeline
│       ├── src/
│       └── .env.example       Non-Docker worker environment template
├── packages/
│   ├── broker/                 NATS JetStream client
│   ├── config/                 Shared environment validation
│   ├── database/               MySQL schema, migrations and seed script
│   ├── detection-engine/       Detection and correlation rules
│   ├── event-schema/           Canonical event schema
│   ├── normalization/          Event normalization
│   ├── parsers/                JSON, syslog, Linux, Windows and web-log parsers
│   └── redaction/              Sensitive-value redaction
├── config/
│   ├── parsers.json            Parser order and custom parser mappings
│   ├── normalization.json      Severity and outcome normalization
│   ├── detection-rules.json    Configurable detection rules
│   └── risk-scoring.json       Risk score and alert thresholds
├── rules/sigma/                Optional Sigma rules
├── data/                       Local enrichment data
├── docker-compose.yml          Local and production-like service definitions
├── .env.example               Docker and root command environment template
├── package.json               npm workspace commands
└── README.md
```

### Service responsibilities

| Service | Default address | Responsibility |
|---|---|---|
| Dashboard | `http://localhost:5174` with Docker, `http://localhost:5173` with Vite | View logs, alerts, incidents, sources and reports |
| API | `http://localhost:4000` | Receive logs, serve dashboard data and provide Socket.IO events |
| Worker | Internal; health listener uses port `9100` | Parse, normalize, redact, store and detect |
| MySQL | Host port `3308` | Persistent events, alerts, users, rules and incidents |
| NATS | `nats://localhost:4222` | Durable transport between the API and worker |

The API and worker are both backend services. Both must be running for an accepted HTTP log to reach MySQL.

## Requirements

### Recommended

- Git
- Docker Desktop or Docker Engine
- Docker Compose v2
- At least 4 GB of free memory for the local stack

### For running Node.js services directly

- Node.js 22 or later
- npm
- MySQL 8.4
- NATS 2.10 with JetStream enabled

Check the installed tools:

```bash
git --version
docker --version
docker compose version
node --version
npm --version
```

## Recommended setup with Docker

Docker is the easiest setup because it starts MySQL, NATS, the migration job, API, worker and dashboard with compatible networking.

### 1. Clone and enter the repository

```bash
git clone https://github.com/ashirspace/siem-log-analytics-starter.git
cd siem-log-analytics-starter
```

Switch to the required branch if necessary:

```bash
git switch Ashir
```

### 2. Create the root environment file

```bash
cp .env.example .env
```

Edit the new `.env` file in the repository root. Replace every `CHANGE_ME` value and add `CORS_ORIGINS`, which is required by Docker Compose.

A minimal local example is:

```dotenv
NODE_ENV=development

MYSQL_USER=siem
MYSQL_PASSWORD=replace_with_database_password
MYSQL_ROOT_PASSWORD=replace_with_different_root_password
MYSQL_DATABASE=siem
MYSQL_PORT=3308

# Used by npm commands running on the host machine.
DATABASE_URL=mysql://siem:replace_with_database_password@localhost:3308/siem

# Used by API, worker and migration containers.
DATABASE_INTERNAL_URL=mysql://siem:replace_with_database_password@mysql:3306/siem

JWT_ACCESS_SECRET=replace_with_at_least_32_random_characters
JWT_REFRESH_SECRET=replace_with_another_32_random_value

INGEST_API_KEY=replace_with_a_long_random_ingestion_key
INGEST_API_KEY_HEADER=x-api-key
INGEST_BODY_LIMIT=2mb
INGEST_MAX_BATCH_SIZE=1000
INGEST_DEFAULT_SOURCE=http-ingest
INGEST_DEFAULT_SOURCE_TYPE=application
INGEST_DEFAULT_INTEGRATION=http-json

DEFAULT_TENANT_ID=default
DEFAULT_ORGANIZATION_ID=default
SEED_TENANT_NAME=default
SEED_ADMIN_EMAIL=admin@example.com
SEED_ADMIN_DISPLAY_NAME=Sentinel Flow Administrator
SEED_ADMIN_PASSWORD=replace_with_a_strong_dashboard_password

# The exact browser origin used to open the dashboard.
CORS_ORIGINS=http://localhost:5174

# This value is compiled into the Docker dashboard image.
VITE_API_URL=http://localhost:4000

N8N_ENABLED=false
```

Generate secure values instead of inventing short passwords:

```bash
openssl rand -hex 32
```

Run the command separately for the JWT access secret, refresh secret and ingestion key.

### 3. Understand the two database URLs

The two URLs point to the same MySQL database but are used from different networks:

| Variable | Used by | Correct host and port |
|---|---|---|
| `DATABASE_URL` | npm migration, seed, API and worker commands running on your computer | `localhost:3308` |
| `DATABASE_INTERNAL_URL` | Docker containers | `mysql:3306` |

Do not use `localhost` in `DATABASE_INTERNAL_URL`. Inside the API container, `localhost` means the API container itself, not MySQL.

If the database password contains reserved URL characters, URL-encode it in both URLs. Examples: `@` becomes `%40`, `#` becomes `%23`, and `:` becomes `%3A`. The plain `MYSQL_PASSWORD` value is not URL-encoded.

### 4. Build the containers and run migrations

```bash
docker compose --profile lite build
docker compose --profile lite up migrate
```

The migration command should finish successfully and exit. MySQL data is stored in a Docker volume, so it remains after normal container restarts.

### 5. Create the first tenant and dashboard administrator

```bash
docker compose --profile lite run --rm --no-deps \
  api node packages/database/dist/seed.js
```

This uses these values from the root `.env`:

- `SEED_TENANT_NAME`
- `SEED_ADMIN_EMAIL`
- `SEED_ADMIN_DISPLAY_NAME`
- `SEED_ADMIN_PASSWORD`

The seed command is safe to run again. It skips the administrator if the configured email already exists.

### 6. Start the backend and frontend

```bash
docker compose --profile lite up -d api worker dashboard
```

Check container status:

```bash
docker compose --profile lite ps
```

The `api`, `worker`, `mysql`, `nats` and `dashboard` services should be running. The `migrate` service should show that it exited successfully.

### 7. Check API readiness

```bash
curl http://localhost:4000/api/system/readiness
```

Expected response:

```json
{
  "ready": true,
  "checks": {
    "mysql": "ok",
    "nats": "ok"
  }
}
```

The simpler liveness endpoints are:

```text
http://localhost:4000/api/health
http://localhost:4000/api/system/health
```

### 8. Open and sign in to the dashboard

Open:

```text
http://localhost:5174
```

Sign in with the `SEED_ADMIN_EMAIL` and `SEED_ADMIN_PASSWORD` values from the root `.env`.

### 9. Stop or restart the stack

Stop the services without deleting data:

```bash
docker compose --profile lite down
```

Restart:

```bash
docker compose --profile lite up -d api worker dashboard
```

Do not add `-v` to `docker compose down` unless you intentionally want to delete the MySQL and NATS volumes.

## Environment variables and configuration locations

### Docker setup

For Docker, place the shared values in:

```text
<repository-root>/.env
```

Docker Compose reads that file and passes the appropriate values to each container.

### Non-Docker setup

For services run directly through npm, use:

| File | Values placed there |
|---|---|
| Root `.env` | Host `DATABASE_URL` and database seed values |
| `apps/api/.env` | API port, MySQL URL, NATS URL, JWT secrets, dashboard origin and ingestion key |
| `apps/worker/.env` | MySQL URL, NATS URL and paths to parser/rule configuration |
| `apps/dashboard/.env` | Browser-visible API URL |

Create them from the templates:

```bash
cp .env.example .env
cp apps/api/.env.example apps/api/.env
cp apps/worker/.env.example apps/worker/.env
cp apps/dashboard/.env.example apps/dashboard/.env
```

### Important configuration values

| Value | Docker location | Non-Docker location | Purpose |
|---|---|---|---|
| MySQL username/password/database | Root `.env` | MySQL server plus app environment files | Creates and connects to MySQL |
| `DATABASE_URL` | Root `.env` | Root, API and worker environment files | MySQL connection URL |
| `DATABASE_INTERNAL_URL` | Root `.env` | Not used | MySQL URL used inside Compose |
| `INGEST_API_KEY` | Root `.env` | `apps/api/.env` | Authenticates incoming logs |
| `JWT_ACCESS_SECRET` | Root `.env` | `apps/api/.env` and `apps/worker/.env` | Signs dashboard access tokens |
| `JWT_REFRESH_SECRET` | Root `.env` | `apps/api/.env` and `apps/worker/.env` | Refresh-token configuration |
| `CORS_ORIGINS` | Root `.env` | `apps/api/.env` | Browser origin allowed to call the API |
| `VITE_API_URL` | Root `.env` | `apps/dashboard/.env` | API address used by the dashboard |
| `NATS_URL` | Set by Compose | `apps/api/.env` and `apps/worker/.env` | API-to-worker transport |
| `GEOIP_PROVIDER` | Root `.env` | `apps/worker/.env` | Enables approximate public-IP location with `maxmind_local` |
| `MAXMIND_DB_PATH` | Root `.env` | `apps/worker/.env` | Path to the GeoLite2/GeoIP2 City `.mmdb` file |
| Parser/rule file paths | Set by Compose | `apps/worker/.env` | Tells the worker where configuration files live |

`VITE_API_URL` is exposed to browsers and must never contain a secret. `INGEST_API_KEY` must remain server-side.

### Pipeline configuration files

Change pipeline behavior in these files:

| File | What to configure |
|---|---|
| `config/parsers.json` | Parser order and custom fields |
| `config/normalization.json` | Canonical severity and outcome mapping |
| `config/detection-rules.json` | Configurable detection rules |
| `config/risk-scoring.json` | Risk score and alert thresholds |

Restart the worker after changing these files:

```bash
docker compose --profile lite restart worker
```

## Run services without application containers

Use this method when developing the API, worker or dashboard source code.

### 1. Prepare the environment files

Create the four environment files described above. For local services, use:

```dotenv
# apps/api/.env and apps/worker/.env
DATABASE_URL=mysql://siem:your_password@localhost:3308/siem
NATS_URL=nats://localhost:4222
```

Use this frontend value:

```dotenv
# apps/dashboard/.env
VITE_API_URL=http://localhost:4000
```

The API must allow the Vite development origin:

```dotenv
# apps/api/.env
FRONTEND_ORIGIN=http://localhost:5173
CORS_ORIGINS=http://localhost:5173
```

### 2. Start MySQL and NATS

```bash
docker compose --profile lite up -d mysql nats
```

### 3. Install dependencies and build shared packages

```bash
npm ci
npm run build:packages
```

Shared packages publish their runtime code under `dist`, so build them before starting the API or worker.

### 4. Run the migration and seed

```bash
npm run db:migrate
npm run db:seed
```

These commands read the root `.env`.

### 5. Start each application

Open three terminals in the repository root.

Terminal 1 — API:

```bash
npm run dev:api
```

Terminal 2 — worker:

```bash
npm run dev:worker
```

Terminal 3 — dashboard:

```bash
npm run dev:dashboard
```

Then open `http://localhost:5173`.

## Connect any hosted backend

Sentinel Flow uses a universal HTTPS ingestion contract, so the monitored application can run in any language and on
any hosting platform. The dashboard includes guided setup for AWS, Azure, Google Cloud, Vercel, Render, Railway,
Hostinger, DigitalOcean, VPS or dedicated servers, Docker or Kubernetes, and other providers. It generates tailored
snippets for universal HTTP/cURL, Node.js/Express, Next.js, Python, Django/Flask, PHP, Laravel, Java, Spring Boot,
C#/.NET, Go, and Ruby/Rails.

The external application never connects to Sentinel Flow's MySQL database. Its backend sends selected JSON events to a
unique HTTPS ingestion URL using a generated API key.

### Easiest method: use the Connect Backend dashboard

You do not need to edit Sentinel Flow backend files or create database records manually. Sign in to Sentinel Flow and open:

```text
Manage → Connect backend
```

The dashboard performs the complete connection setup:

1. Select the backend's hosting provider.
2. Select its programming language or framework.
3. Enter the application's public URL.
4. Select **Generate connection**.
5. Copy the generated ingestion URL, API key, and source name into the backend host's environment settings.
6. Copy the tailored helper and usage snippet into backend-only code.
7. Restart or redeploy the backend and perform the instrumented action once.
8. Return to Sentinel Flow and select **Test Connection**.
9. Incoming events appear in real time beneath the connection setup and on **Live Logs**.

Each connection receives a unique endpoint such as
`https://siem-api.yourcompany.com/api/ingest/CONNECTION_ID` and a unique API key. Sentinel Flow stores only a secure
hash of the key, so the complete secret is displayed only after creation or regeneration. Disconnecting a backend
invalidates its key immediately. Regenerating a key also invalidates the previous key.

Entering a public URL alone cannot read private server logs. The backend must deliberately send selected events using
the generated snippet. This works regardless of provider because it is an ordinary outbound HTTPS request.

### Where to place settings on each host

| Hosting platform | Where the generated variables belong |
|---|---|
| AWS | Lambda/ECS/App Runner environment or Secrets Manager; on EC2 use the service environment |
| Azure | App Service, Function, or Container App **Configuration** |
| Google Cloud | Cloud Run/Functions/GKE variables or Secret Manager; on a VM use the service environment |
| Vercel | Project **Settings → Environment Variables** |
| Render | Web Service **Environment** |
| Railway | Service **Variables** |
| Hostinger | hPanel application settings or the VPS service environment file |
| DigitalOcean | App Platform environment variables or the Droplet service environment |
| VPS/dedicated server | A backend-only `.env` or systemd `EnvironmentFile` outside the public web directory |
| Docker/Kubernetes | Container environment, Compose `env_file`, or a Kubernetes Secret |
| Other providers | The host's server-side environment-variable or secret-manager screen |

Never add the API key to client-side JavaScript, mobile application bundles, public HTML, or variable names beginning
with `NEXT_PUBLIC_`, `VITE_`, `PUBLIC_`, or another framework-specific public prefix.

### Beginner example: connect Wellnest on Vercel

Suppose the live website is:

```text
https://wellnest-mu-ruby.vercel.app/
```

#### Step 1: create the connection

1. Open the Sentinel Flow dashboard.
2. Select **Connect backend** from the left navigation.
3. Choose **Vercel** and **Next.js** (or the actual Wellnest backend runtime).
4. Enter `https://wellnest-mu-ruby.vercel.app/`.
5. Select **Generate connection**.
6. Keep the page open because the complete key is shown only once.

The page generates values similar to:

```dotenv
SENTINEL_FLOW_INGEST_URL=https://siem-api.yourcompany.com/api/ingest/GENERATED_CONNECTION_ID
SENTINEL_FLOW_API_KEY=sf_live_generated_secret_value
SENTINEL_FLOW_SOURCE=wellnest-mu-ruby.vercel.app
```

`SENTINEL_FLOW_INGEST_URL` is generated for this connection and must use the public HTTPS address of the Sentinel Flow
API. A live Vercel deployment—or any other remotely hosted backend—cannot send logs to `http://localhost:4000`.

#### Step 2: add the variables to Wellnest

In the Wellnest Vercel project, add the three generated values as server environment variables. Add them to the Production environment and redeploy Wellnest.

Do not name the secret `NEXT_PUBLIC_SENTINEL_FLOW_API_KEY`, `VITE_SENTINEL_FLOW_API_KEY` or anything else that exposes it to browser code.

#### Step 3: add the generated helper

In the Wellnest source repository:

1. Create `src/lib/sentinel-flow.ts`.
2. Copy the helper displayed by Sentinel Flow into that file.
3. Keep the file server-side.

The helper sends JSON to the connection's unique endpoint:

```http
POST https://siem-api.yourcompany.com/api/ingest/GENERATED_CONNECTION_ID
content-type: application/json
x-api-key: sf_live_generated_secret_value
```

#### Step 4: call it from signup or login

Open the server-side route that creates the user or verifies the login. Import the helper and call it after the operation:

```ts
import { sendToSentinelFlow } from "@/lib/sentinel-flow";

await sendToSentinelFlow({
  eventType: "account",
  action: "signup",
  outcome: "success",
  severity: "informational",
  user: createdUser.id,
  sourceIp: clientIp,
  method: "POST",
  url: "/signup",
  statusCode: 201,
  message: "New account registration completed"
}).catch((error) => {
  console.error("Sentinel Flow log delivery failed", error);
});
```

Place this in a Next.js route handler, server action, Express controller or other backend handler. Do not place it in the signup React component.

#### Step 5: verify the connection

1. Redeploy Wellnest.
2. Complete one test signup or login at `https://wellnest-mu-ruby.vercel.app/`.
3. Wait a few seconds.
4. Return to **Connect backend** in Sentinel Flow.
5. Select the Wellnest connection.
6. Select **Test Connection**.

The status changes to **Connected** after Sentinel Flow has received and stored a real event. The event then appears in:

- The **Incoming backend logs** panel on the connection page
- The main **Live Logs** page
- MySQL's `events` table
- The **Alerts** page if it matches a detection rule

If the test remains disconnected, expand **Connection not working?** on the page. Confirm that Wellnest was redeployed, the code runs on the backend, the generated key is unchanged, and the Sentinel Flow API URL is public.

### Connection requirements

You need:

1. Access to the external application's backend code or server log handler.
2. A Sentinel Flow API URL reachable from that backend.
3. The same ingestion key configured on both systems.
4. Server-side environment variable support on the website host.
5. A list of security and operational events the website should send.

For a live website, `http://localhost:4000` will not work. Deploy the Sentinel Flow API to a reachable HTTPS address such as:

```text
https://siem-api.example.com
```

The monitored application does not need MySQL credentials and must never connect directly to the Sentinel Flow database.

### Manual setup without the dashboard

The dashboard is recommended because it creates scoped credentials and generates language-specific code. Administrators
can also use the global ingestion endpoint manually when `INGEST_API_KEY` or `INGEST_API_KEYS` is configured.

#### 1. Add variables to the external backend

Add these values to the website's server-side environment:

```dotenv
SENTINEL_FLOW_INGEST_URL=https://siem-api.example.com/api/logs
SENTINEL_FLOW_API_KEY=the_same_value_as_sentinel_flow_INGEST_API_KEY
SENTINEL_FLOW_SOURCE=application-production
```

On a hosted application, add them through the hosting provider's server environment settings and redeploy the website.

Do not use public variable prefixes such as `VITE_`, `NEXT_PUBLIC_` or `PUBLIC_` for the API key.

#### 2. Add a server-side sender

For Node.js 22, create a backend-only module such as `src/lib/sentinel-flow.ts` in the external website:

```ts
export interface SecurityEvent {
  eventType: string;
  action: string;
  outcome: "success" | "failure" | "unknown";
  severity: "informational" | "low" | "medium" | "high" | "critical";
  message: string;
  user?: string;
  sourceIp?: string;
  method?: string;
  url?: string;
  statusCode?: number;
  tags?: string[];
}

export async function sendSecurityEvent(event: SecurityEvent): Promise<void> {
  const ingestUrl = process.env.SENTINEL_FLOW_INGEST_URL;
  const apiKey = process.env.SENTINEL_FLOW_API_KEY;

  if (!ingestUrl || !apiKey) {
    throw new Error("Sentinel Flow environment variables are missing");
  }

  const response = await fetch(ingestUrl, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "x-api-key": apiKey
    },
    body: JSON.stringify({
      timestamp: new Date().toISOString(),
      source: process.env.SENTINEL_FLOW_SOURCE ?? "external-website",
      service: "website-backend",
      environment: process.env.NODE_ENV ?? "production",
      ...event
    }),
    signal: AbortSignal.timeout(5000)
  });

  if (response.status !== 202) {
    const responseBody = await response.text();
    throw new Error(
      `Sentinel Flow rejected the event: ${response.status} ${responseBody}`
    );
  }
}
```

Call this module only from an API route, server action, controller or other backend code. Calling it from a React component would expose the ingestion key.

#### 3. Send useful events

Send structured events for:

- Successful and failed signups
- Successful and failed logins
- Password-reset requests
- Password, email, role or permission changes
- Admin actions
- Access-denied responses
- Server errors
- Sensitive record access
- Configuration changes

Example failed login:

```ts
try {
  await sendSecurityEvent({
    eventType: "authentication",
    action: "login",
    outcome: "failure",
    severity: "medium",
    user: attemptedAccountId,
    sourceIp: clientIp,
    method: "POST",
    url: "/login",
    statusCode: 401,
    message: "Application login failed",
    tags: ["authentication"]
  });
} catch (error) {
  console.error("Could not send the security event", error);
}
```

Example successful signup:

```ts
try {
  await sendSecurityEvent({
    eventType: "account",
    action: "signup",
    outcome: "success",
    severity: "informational",
    user: createdUser.id,
    sourceIp: clientIp,
    method: "POST",
    url: "/signup",
    statusCode: 201,
    message: "New account registration completed",
    tags: ["account", "signup"]
  });
} catch (error) {
  console.error("Could not send the security event", error);
}
```

Send the event after the website operation has completed. Decide whether a logging failure should be retried, but do not normally fail a valid customer login or signup solely because the SIEM is temporarily unavailable.

#### 4. Use the supported HTTP contract

| Method | Endpoint | Request body | Success response |
|---|---|---|---|
| `POST` | `/api/ingest/:connectionId` | One JSON event using that connection's generated key | HTTP `202`, `{"accepted":true}` |
| `POST` | `/api/ingest/:connectionId/bulk` | An array or one JSON event using that connection's key | HTTP `202`, `{"accepted":<count>}` |
| `POST` | `/api/logs` | One JSON event | HTTP `202`, `{"accepted":true}` |
| `POST` | `/api/logs/bulk` | An array or one JSON event | HTTP `202`, `{"accepted":<count>}` |

The bulk endpoint processes up to 1,000 items per request in the current API implementation.

The default authentication header is:

```http
x-api-key: your-ingestion-key
```

Dashboard-created keys are accepted only by their matching unique endpoint (and the backwards-compatible global
endpoint). Administrator-configured `INGEST_API_KEY`/`INGEST_API_KEYS` values are accepted by `/api/logs`. The header
name comes from `INGEST_API_KEY_HEADER` and defaults to `x-api-key`; generated snippets automatically use the configured
name.

### Recommended event fields

| Field | Example | Why it matters |
|---|---|---|
| `timestamp` | `2026-07-24T10:15:00.000Z` | Orders events correctly |
| `source` | `wellnest-production` | Identifies the connected website |
| `severity` | `medium` | Supplies initial severity |
| `eventType` | `authentication` | Allows rules to categorize the event |
| `action` | `login` | Describes the activity |
| `outcome` | `failure` | Allows success/failure detection |
| `sourceIp` | `203.0.113.20` | Enables IP-based detection |
| `user` | `user-1234` | Enables account-based detection |
| `message` | `Application login failed` | Gives analysts readable context |
| `method` | `POST` | Preserves HTTP context |
| `url` | `/login` | Identifies the application route |
| `statusCode` | `401` | Preserves the response status |
| `tags` | `["authentication"]` | Improves filtering |

Do not send passwords, cookies, session tokens, authorization headers, secret keys, password-reset tokens, complete payment data or unnecessary personal information.

## Test ingestion manually

### Send one event

Replace the URL and key if Sentinel Flow is deployed remotely:

```bash
curl -i --request POST http://localhost:4000/api/logs \
  --header 'content-type: application/json' \
  --header 'x-api-key: YOUR_INGEST_API_KEY' \
  --data '{
    "timestamp": "2026-07-24T10:15:00.000Z",
    "source": "manual-test",
    "service": "website-backend",
    "environment": "development",
    "severity": "medium",
    "eventType": "authentication",
    "action": "login",
    "outcome": "failure",
    "sourceIp": "203.0.113.20",
    "user": "test-user",
    "method": "POST",
    "url": "/login",
    "statusCode": 401,
    "message": "Manual failed-login test"
  }'
```

Expected result:

```http
HTTP/1.1 202 Accepted
```

```json
{"accepted":true}
```

`202` means NATS accepted the raw event. The worker still needs to parse and store it asynchronously, which normally takes only a short time.

### Send a bulk request

```bash
curl -i --request POST http://localhost:4000/api/logs/bulk \
  --header 'content-type: application/json' \
  --header 'x-api-key: YOUR_INGEST_API_KEY' \
  --data '[
    {
      "timestamp": "2026-07-24T10:16:00.000Z",
      "source": "manual-test",
      "severity": "informational",
      "eventType": "account",
      "action": "signup",
      "outcome": "success",
      "message": "Bulk test event one"
    },
    {
      "timestamp": "2026-07-24T10:16:01.000Z",
      "source": "manual-test",
      "severity": "medium",
      "eventType": "authentication",
      "action": "login",
      "outcome": "failure",
      "sourceIp": "203.0.113.20",
      "message": "Bulk test event two"
    }
  ]'
```

Expected response:

```json
{"accepted":2}
```

### Generate a detection alert

The built-in brute-force rule requires five failed authentication events for the same source IP or user within five minutes. Send five events with:

```json
{
  "eventType": "authentication",
  "outcome": "failure",
  "sourceIp": "203.0.113.20"
}
```

Use a different timestamp for each event. The fifth stored event should produce an alert.

## View logs and alerts

### Dashboard

1. Open `http://localhost:5174` for Docker or `http://localhost:5173` for Vite.
2. Sign in with the seeded administrator account.
3. Open **Live Logs**.
4. Search for the `source` value used in the test, such as `manual-test`.
5. Open **Alerts** to see detections.

New events are also pushed to the dashboard over Socket.IO while the dashboard is open.

### Enable approximate attacker regions

SentinelFlow derives **Region** from the event's `sourceIp`, which must be the original public client/attacker IP sent by the monitored backend. It does not use the SentinelFlow server's IP. IP geolocation is approximate: it commonly identifies a city, state/region and country near the network's location, not a street address or person.

The default `GEOIP_PROVIDER=none` keeps SentinelFlow fully operational without a GeoIP database. To enable local lookups:

1. Create a free MaxMind GeoLite account and download the current **GeoLite2 City** database in binary `.mmdb` format.
2. Save the extracted file at `data/GeoLite2-City.mmdb`.
3. In the root `.env` used by Docker, set:

   ```dotenv
   GEOIP_PROVIDER=maxmind_local
   MAXMIND_DB_PATH=/app/enrichment-data/GeoLite2-City.mmdb
   ```

4. Rebuild and restart the worker:

   ```bash
   docker compose --profile lite up -d --build worker
   ```

5. Send a new event containing a real public `sourceIp`. Open **Live Logs** and confirm the Region column shows `City, Region, Country`. The row also shows MaxMind's approximate accuracy radius when available.

For a worker running directly on the host, set `MAXMIND_DB_PATH=../../data/GeoLite2-City.mmdb` in `apps/worker/.env`.

Private, loopback, carrier-NAT and reserved addresses such as `127.0.0.1`, `10.x.x.x` and `192.168.x.x` intentionally display **Local network**. A localhost visitor cannot be geolocated because that address never leaves the local machine. If the monitored backend is behind a reverse proxy or load balancer, configure that backend to trust only its known proxy and send the verified original client IP; do not blindly trust arbitrary `X-Forwarded-For` headers.

If a public IP still shows **Not available**, check:

```bash
docker compose exec worker test -r /app/enrichment-data/GeoLite2-City.mmdb
docker compose logs --tail=100 worker
```

Then verify the file is current, `GEOIP_PROVIDER` is `maxmind_local`, and the event payload actually contains a public `sourceIp`. GeoLite data must be kept updated under its license terms.

### API

For local testing, view recent records:

```bash
curl 'http://localhost:4000/api/logs?limit=20'
curl 'http://localhost:4000/api/alerts?limit=20'
```

These legacy dashboard routes are currently unauthenticated. Keep them private in production or protect them at a reverse proxy/API gateway.

### MySQL

Open a MySQL shell inside the container:

```bash
docker compose exec mysql sh -lc \
  'mysql -u"$MYSQL_USER" -p"$MYSQL_PASSWORD" "$MYSQL_DATABASE"'
```

Useful queries:

```sql
SELECT
  timestamp,
  source,
  severity,
  event_type,
  event_action,
  event_outcome,
  source_ip,
  user_name,
  message
FROM events
ORDER BY timestamp DESC
LIMIT 20;
```

```sql
SELECT
  created_at,
  title,
  severity,
  risk_score,
  status,
  source_ip,
  user_name
FROM alerts
ORDER BY created_at DESC
LIMIT 20;
```

Check events that could not be processed:

```sql
SELECT stage, reason, created_at
FROM dead_letter_events
ORDER BY created_at DESC
LIMIT 20;
```

Exit the MySQL shell with:

```sql
exit
```

### Container logs

Follow API and worker output:

```bash
docker compose logs -f api worker
```

Inspect one service:

```bash
docker compose logs --tail=200 api
docker compose logs --tail=200 worker
docker compose logs --tail=200 mysql
docker compose logs --tail=200 nats
```

## Production deployment notes

For a live website integration:

1. Deploy the API, worker, MySQL and NATS together or on mutually reachable private networks.
2. Give the API a public HTTPS hostname.
3. Keep MySQL and NATS private.
4. Configure persistent storage and MySQL backups.
5. Use unique production database passwords, JWT secrets and ingestion keys.
6. Set `CORS_ORIGINS` to the deployed dashboard origin.
7. Set `VITE_API_URL` to the public API origin before building the dashboard.
8. Use the dashboard-generated `SENTINEL_FLOW_INGEST_URL`, which contains the public API origin and connection ID.
9. Allow the monitored backend to make outbound HTTPS requests to `POST /api/ingest/:connectionId`.
10. Protect all dashboard and read routes with authentication or a private network.

Important current security boundary:

- `POST /api/ingest/:connectionId` and its bulk variant require the API key generated for that exact connection.
- `POST /api/logs` and `POST /api/logs/bulk` require a valid global or dashboard-generated ingestion key.
- Some legacy read, report, mutation and test routes are not protected by the ingest key.
- `POST /api/test/generate` should be blocked in production.
- CORS does not secure server-to-server endpoints.

A production reverse proxy or API gateway should expose only the required ingestion routes to external websites and keep dashboard/read routes authenticated or private.

When `VITE_API_URL` changes in Docker, rebuild the dashboard because Vite embeds it at build time:

```bash
docker compose --profile lite up --build -d dashboard
```

## Troubleshooting

### Docker reports that `CORS_ORIGINS` is missing

Add this to the root `.env`:

```dotenv
CORS_ORIGINS=http://localhost:5174
```

For a deployed dashboard, use its exact HTTPS origin without a path.

### API readiness reports `mysql: error`

Check:

```bash
docker compose ps
docker compose logs --tail=200 mysql api
```

Confirm:

- `MYSQL_USER`, `MYSQL_PASSWORD` and `MYSQL_DATABASE` match both database URLs.
- `DATABASE_URL` uses `localhost:3308`.
- `DATABASE_INTERNAL_URL` uses `mysql:3306`.
- Special password characters are URL-encoded in connection URLs.
- The migration completed successfully.

Rerun the migration:

```bash
docker compose --profile lite up migrate
```

### API readiness reports `nats: error`

Check:

```bash
docker compose ps nats
docker compose logs --tail=200 nats api worker
```

For Docker, the API and worker must use `nats://nats:4222`. For host processes, use `nats://localhost:4222`.

### Ingestion returns `401 Invalid or missing x-api-key`

The request must contain:

```http
x-api-key: exact global or dashboard-generated ingestion key
```

Check for extra spaces, quotes, a regenerated key, a disconnected website or using a different environment. Restart the API after changing a global environment key; dashboard-generated keys take effect immediately.

### Ingestion returns `202` but no log appears

`202` confirms API-to-NATS publication, not database storage.

Check:

```bash
docker compose ps worker nats mysql
docker compose logs --tail=200 worker
```

Then query `dead_letter_events`. Common causes are:

- The worker is not running.
- The worker cannot reach NATS or MySQL.
- A parser or normalization configuration file is invalid.
- The event is identical to an already stored event and is deduplicated.

### Logs appear but no alert is created

Alerts require a detection rule match. For the brute-force test, send at least five events within five minutes with:

- `eventType` equal to `authentication`
- `outcome` equal to `failure`
- The same `sourceIp` or `user`
- Different timestamps

Also inspect worker logs and the rule configuration.

### The live website cannot connect to Sentinel Flow

A deployed website cannot call an API at `localhost`. Use a public HTTPS API hostname or a private network reachable from the website backend.

Verify from the website's server environment, not only from your laptop:

```bash
curl https://siem-api.example.com/api/system/readiness
```

Check DNS, TLS certificates, firewall rules and the website's server environment variables.

### Browser reports a CORS error while sending logs

Do not send authenticated SIEM events directly from browser code. Move the request to the website backend so the ingestion key remains secret.

For the Sentinel Flow dashboard itself, make sure `CORS_ORIGINS` exactly matches the origin in the browser address bar.

### Dashboard cannot reach the API

Check `VITE_API_URL`:

- Docker: root `.env`
- Vite development: `apps/dashboard/.env`

Restart Vite after editing its environment file. Rebuild the Docker dashboard after editing the root value.

### Dashboard login fails

Confirm the email and password match the seed values. Check whether the user exists:

```bash
docker compose exec mysql sh -lc \
  'mysql -u"$MYSQL_USER" -p"$MYSQL_PASSWORD" "$MYSQL_DATABASE" -e "SELECT email, active, failed_login_attempts, locked_until FROM users;"'
```

If the user was never created, rerun the seed command. Repeated incorrect passwords can lock an account temporarily.

### A port is already in use

The defaults are:

| Port | Service |
|---:|---|
| `4000` | API |
| `5173` | Vite dashboard |
| `5174` | Docker dashboard |
| `3308` | MySQL on the host |
| `4222` | NATS client |
| `8222` | NATS monitoring |

Stop the conflicting program or change the corresponding environment/Compose port mapping. If `MYSQL_PORT` changes, update the host `DATABASE_URL` as well.

### Clean rebuild

Rebuild application containers without deleting stored data:

```bash
docker compose --profile lite build --no-cache api worker dashboard
docker compose --profile lite up -d api worker dashboard
```

Use volume deletion only when you intentionally want a completely empty database:

```bash
docker compose --profile lite down -v
```

This permanently deletes local MySQL, NATS and archive volumes.

## Validation commands

After changing the code or configuration, run:

```bash
npm run build
npm run typecheck
npm test
docker compose config
```
