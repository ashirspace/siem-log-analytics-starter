# Detection Engine

## Architecture

`packages/detection-engine` exports a `DetectionEngine` that evaluates every registered `Rule`
against one normalized `CanonicalEvent` at a time. It is invoked from
`apps/worker/src/pipeline/enrich-and-detect.ts`, immediately after the event is stored in
Postgres and enriched (asset/user/threat-intel lookups), so detection always runs against
durable data — never against an in-memory buffer.

```text
Postgres event stored
  -> enrichment (asset, user, GeoIP, threat intel)
  -> base risk score computed and written back onto the event
  -> DetectionEngine.evaluate(event, context)
       for each rule:
         detection = rule.evaluate(event, context)
         if detection and not correlation.isSuppressed(dedupeKey):
           correlation.recordFire(dedupeKey, suppressionWindow)
           record "precursor" markers (ip/host/user) for correlation rules to consume
           -> alert created in Postgres, alert_events linked, siem.alerts.created published
```

## Rule types

- **Pattern** (`ruleType: 'pattern'`): a regex/predicate match against a single event. No
  database access. Example: `WEB-SQLI-001`.
- **Threshold** (`ruleType: 'threshold'`): queries the indexed `events` table directly for a
  true sliding-window count (see `packages/detection-engine/src/helpers/threshold.ts`) rather
  than maintaining a separate counter — this guarantees the count always matches what is
  actually stored, and survives a worker restart automatically since it isn't cached anywhere.
  Example: `AUTH-BRUTE-FORCE-001`.
- **Correlation** (`ruleType: 'correlation'`): reads short-lived "precursor" state written by
  an earlier rule firing (`packages/correlation`, Postgres-backed, survives restarts) to detect
  multi-stage sequences. Example: `AUTH-SUCCESS-AFTER-FAILURES-001` fires when a successful
  login follows a recent `AUTH-BRUTE-FORCE-001` detection for the same actor.
- **Sigma** (`ruleType: 'sigma'`): YAML rules under `rules/sigma/`, loaded and compiled into the
  same `Rule` interface by `packages/detection-engine/src/sigma/adapter.ts` — see
  `docs/SIGMA_SUPPORT.md` for exactly what subset of Sigma syntax is supported.

Every rule carries the full metadata required by the spec: stable ID, version, severity,
confidence, required data sources, MITRE tactics/techniques, grouping fields, time window,
suppression window, false-positive guidance, and recommended action. This metadata is
persisted into the `rules` table at worker startup (`apps/worker/src/pipeline/rules-sync.ts`)
so it is queryable, not just embedded in code.

## Risk scoring formula

`packages/detection-engine/src/risk-score.ts` computes a transparent 0-100 score:

```text
base                = severity mapped to 0-65 (informational=0 ... critical=65)
+ assetCriticality  = 0-12 (low=0, medium=3, high=7, critical=12)
+ privilegedUser    = +8 if the actor is a privileged account
+ threatReputation  = 0-10, scaled from the highest-confidence threat-intel match
+ publicFacing      = +3 if the asset is internet-facing
+ frequency         = 0-7, scaled from how many related events contributed to the detection
+ multiStageBonus   = +10 if this detection is part of a correlated, multi-stage chain
= rawSum, clamped to [0, 100]

finalScore = round(clamp(rawSum, 0, 100) * (ruleConfidence / 100))
```

Every event gets a base score (using a fixed detection confidence of 70, since no rule has
fired yet) written to `events.risk_score`. Every alert gets its own score computed using the
firing rule's actual confidence and the detection's related-event count. See
`packages/detection-engine/src/__tests__/risk-score.test.ts` for the boundary tests (near-zero,
near-100, confidence scaling, never exceeding [0,100]).

## Rule catalog

29 rule IDs are implemented, covering all 25 categories the spec requires (some spec categories
map to more than one concrete rule, e.g. the five separate web-attack patterns):

| Type | Rule IDs |
|---|---|
| Pattern | WEB-SQLI-001, WEB-XSS-001, WEB-TRAVERSAL-001, WEB-CMD-INJECTION-001, WEB-JNDI-001, PROC-ENCODED-POWERSHELL-001, PROC-POWERSHELL-DOWNLOAD-EXEC-001, MALWARE-KEYWORD-001, IAM-LOCAL-ADMIN-CREATED-001, IAM-PRIV-GROUP-ADDED-001, PROC-SUSPICIOUS-SERVICE-001, THREAT-KNOWN-MALICIOUS-IP-001, NET-UNUSUAL-OUTBOUND-001, IAM-DISABLED-USER-LOGIN-001 |
| Threshold | AUTH-BRUTE-FORCE-001, AUTH-RDP-BRUTE-FORCE-001, AUTH-PASSWORD-SPRAY-001, AUTH-ONE-IP-MANY-USERS-001, AUTH-ONE-USER-MANY-IPS-001, APP-ERROR-BURST-001, WEB-NGINX-ERROR-BURST-001, WEB-EXCESSIVE-4XX-001 |
| Correlation | AUTH-SUCCESS-AFTER-FAILURES-001, IAM-PRIV-CHANGE-THEN-ACTION-001, PROC-POWERSHELL-THEN-OUTBOUND-001, WEB-ATTACK-THEN-EXECUTION-001, AUTH-IMPOSSIBLE-TRAVEL-001 |
| Operational (scheduled, not per-event) | SOURCE-SILENCE-001, COLLECTOR-DISCONNECTED-001 |

`AUTH-IMPOSSIBLE-TRAVEL-001` requires `GEOIP_PROVIDER=maxmind_local` with a real database
configured; with the zero-cost `GEOIP_PROVIDER=none` default it never fires, by design — this
is correct behavior per the spec's "must still work with GeoIP disabled" requirement, not a bug.

## Test coverage honesty

Pattern and enrichment-context rules (18 rules) have full unit test coverage (positive,
negative, and several boundary cases) with no database dependency —
`packages/detection-engine/src/__tests__/pattern-rules.test.ts` and `enrichment-rules.test.ts`.

Threshold and correlation rules (13 rules) query Postgres directly and are **not** covered by
`npm test` — they require a live database, same as the worker pipeline consumer in Phase 2.
They were code-reviewed and their SQL query logic was fixed once already during construction
(see `docs/IMPLEMENTATION_STATUS.md`'s Phase 3 entry for the http-status-code / severity-filter
bug this caught). Live end-to-end verification against a running `lite` stack — posting events
that should trigger a threshold rule and a correlation rule, then confirming an alert row
appears — is recorded as **pending** in `docs/IMPLEMENTATION_STATUS.md` and will be completed
the next time the stack is brought up, before Phase 3 is called verified in the same sense
Phase 1-2 were.
