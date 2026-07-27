# Manager deployment

## Prerequisites

- One supported Linux server with Docker Engine and Compose v2.
- At least 20 GB free disk for a pilot; size from observed event volume.
- Internal DNS for the SIEM hostname.
- A company-issued TLS certificate and key whose SAN matches the hostname.
- Outbound access only where required to obtain container images.
- Provisioned SNS/SQS resources and IAM roles from `infra/aws/terraform`.

## Install

```bash
git clone https://github.com/ashirspace/siem-log-analytics-starter
cd siem-log-analytics-starter
git checkout Ashir
cp .env.production.example .env.production
./scripts/siemctl init
nano .env.production
sudo ./scripts/siemctl install
sudo ./scripts/siemctl start
sudo ./scripts/siemctl test
```

`init` fills local application secrets without printing them. Populate the Terraform-created
Secrets Manager secret, set the broker outputs, hostname and TLS paths, configure the bootstrap
administrator, and verify the n8n URL before `install`.
`install` checks Linux, Docker, Compose, disk, ports, secrets, TLS files, and Compose
syntax. `start` builds the images, migrates MySQL, seeds the administrator, and waits for
service health.

Expected result: `status` shows containers healthy and `/health/dependencies` reports
healthy MySQL and AWS SNS/SQS. A worker may show `waiting` until the first event arrives.

HTTP-only operation is acceptable only for an isolated lab. It requires a separate
gateway configuration and must not be used for company logs because source keys and JWTs
would cross the network without encryption.
