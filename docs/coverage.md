# Audit coverage ledger

Updated for v0.9.0. All 194 catalogue IDs have initial static detection, optional imported evidence comparison, or explicit contract/budget comparison paths. Zero IDs remain without an initial implementation path. This is not exhaustive validation, and no individual scan should be assumed to evaluate all 194 rules.

| Final rule | Evidence type |
|---|---|
| S13 | Imported frontend/server authorization observation |
| S20 | Imported redacted Git history observation (no direct history scan) |
| S54 | Imported registry result matched to declared dependency |
| C14 | Imported dependency usage inventory matched to declared dependency |
| C15 | Static mixed public Python function naming |
| C23 | Explicit per-function decision budget |
| F10 | Imported delayed-response feedback observation |
| F11 | Imported empty-data feedback observation |
| D09 | Imported backup age and restore test observation |
| V11 | Static single-method pure forwarding class |

For optional evidence absent or unresolved, rules remain not verified. Imported observations are not independently authenticated. A no-signal result is not a pass; runtime behavior, applicability, actual security and release readiness require separate evidence. Synthetic tests are not independent accuracy benchmarks.
