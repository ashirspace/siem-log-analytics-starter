# Detection and risk

The worker preserves the rule-based engine: code-defined pattern, threshold,
correlation, enrichment, and supported Sigma rules. It does not use AI/ML.

Rules carry source/platform/category/type/required-field metadata so compatible rules can
be selected before expensive evaluation. Manager-approved overrides control enabled
state, severity, confidence, base score, and suppression window.

Risk is clamped to 0–100 and derives from rule severity/confidence, related-event count,
asset criticality, privileged identity, public exposure, threat confidence, and
multi-stage correlation. Each alert appends a human-readable explanation of the inputs
that raised its score.

Suppression claims and event fingerprints prevent the same activity from creating
duplicate alerts. Default rule tests cover positive, negative, boundary, scoring, and
registry behavior; the release checklist must record any remaining rule-specific test
gaps.
