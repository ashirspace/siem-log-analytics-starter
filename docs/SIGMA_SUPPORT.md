# Sigma Rule Support

`backend/packages/detection-engine/src/sigma/loader.ts` implements a **documented subset** of Sigma. It
does not claim, and must never be described as, full Sigma compatibility.

## Supported

- Rule metadata: `title`, `id`, `status`, `level`, `description`, `logsource`, `tags`,
  `falsepositives`, `fields`.
- MITRE technique extraction from `attack.tN...` tags (e.g. `attack.t1110` → `T1110`).
- Detection selections as flat key/value maps:
  - Plain equality: `fieldName: value` or `fieldName: [value1, value2]` (OR of values).
  - `field|contains: [...]` — substring match, OR of the list.
  - `field|endswith: [...]` — suffix match, OR of the list.
  - `field|startswith: [...]` — prefix match, OR of the list.
- Conditions: a single selection name, `A and B`, `A or B`, `not A` (exactly two operands, no
  parentheses, no nesting).
- Field names are resolved against the canonical event via
  `backend/packages/detection-engine/src/sigma/field-map.ts`, which maps common flat Sigma field names
  (`eventType`, `host`, `user`, `sourceIp`, `processName`, `commandLine`, `message`, ...) onto
  the canonical event's nested structure. An unrecognized field name falls back to a flat
  lookup on the raw event object rather than throwing.

## Not supported (reported, not silently dropped)

- `field|re` (regex modifier), `field|base64`, `field|cidr`, field references (`fieldref`).
- Numeric comparison modifiers (`|gt`, `|lt`, `|gte`, `|lte`).
- `1 of them`, `all of them`, `1 of selection_*`, and any counting/aggregation condition syntax.
- Parenthesized/nested boolean conditions (`(A or B) and C`).
- Sigma correlation rules (the separate multi-document Sigma correlation format).
- Rule collections / `action: global` / rule inheritance.

Any of the above, if present in a `.yml` file under `rules/sigma/`, is recorded in that rule's
`unsupported: string[]` array (visible via `loadSigmaRule`/`loadSigmaDirectory`) and logged as a
warning by the worker at startup (`backend/worker/src/index.ts`) — it is never silently ignored or
treated as if it matched. A rule whose `condition` cannot be compiled at all gets a predicate
that always returns `false` (fails safe: it simply never fires, rather than firing on every
event).

## How Sigma rules run

Each loaded `SigmaRule` is wrapped into the same `Rule` interface every native detection rule
implements (`backend/packages/detection-engine/src/sigma/adapter.ts`), so it is evaluated by
`DetectionEngine.evaluate()` exactly like `AUTH-BRUTE-FORCE-001` or any other built-in rule —
Sigma rules are not UI-only metadata (spec §14). A matching Sigma rule creates a real alert with
`ruleId` prefixed `SIGMA-<sigma-id>` and `ruleType: 'sigma'`.

## Current example rules

`rules/sigma/brute_force_authentication.yml` and `rules/sigma/suspicious_powershell.yml` are
both fully supported by this loader (verified by
`backend/packages/detection-engine/src/__tests__/sigma-loader.test.ts`, which asserts their
`unsupported` array is empty and exercises their predicates against synthetic events). Both
rules functionally duplicate a native rule (`AUTH-BRUTE-FORCE-001` and
`PROC-ENCODED-POWERSHELL-001` respectively) — they exist as portable examples showing the Sigma
path works end-to-end, not because the detection coverage requires both.

## Adding a new Sigma rule

1. Drop a `.yml` file into `rules/sigma/` using only the supported constructs above.
2. Restart the worker (or wait for the next deployment) — rules are loaded once at startup from
   `SIGMA_RULES_PATH` (defaults to `./rules/sigma`, mounted read-only in Docker).
3. Check the worker's startup log for an `unsupported` warning; if present, simplify the rule
   or accept that the unsupported clause will never match.
4. There is no hot-reload or in-UI rule editor yet — that is part of the Phase 4/5 rule-testing
   workflow (spec §14: "enable, disable, versioning, test mode, and replay testing"), not yet
   built.
