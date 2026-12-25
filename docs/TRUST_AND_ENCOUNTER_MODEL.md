# Trust and Encounter Model

## States
- UNKNOWN: no meaningful assessment.
- OBSERVED: an encounter exists; no authority is implied.
- VERIFIED_IDENTITY: a cryptographic identity proof passed.
- LIMITED_COOPERATION: narrow, explicitly scoped cooperation may be considered.
- BLOOM_ELIGIBLE: evidence supports normal bounded workflow for this task, not universal trust.
- RESTRICTED: selected capabilities are unavailable.
- QUARANTINED: relevant input or session is isolated pending review.
- REVOKED: grants are withdrawn.

## Transition rules
Transitions are explicit, revision-checked, time-bounded, and recorded with evidence references where available. Revoked encounters are terminal. Quarantine and restriction cannot silently grant capabilities. Expired sessions are not returned as active.

## Assessment dimensions
Do not compress trust into one scalar. Track identity verification, source provenance, evidence quality, behavioral observations, task scope, requested capability, resource sensitivity, impact, and recency separately. A positive result on one dimension cannot override a hard policy denial on another.

## Review and correction
Every material finding needs supporting evidence, plausible alternatives, confidence, reviewer, and review date. Expire stale findings and provide a correction path. An attempted action is not proof of a completed effect. Unfamiliarity, disagreement, reputation, and model-only allegations are not hostile findings.

## Storage limitation
The reference registry is process-local and expires sessions. It is not durable across restarts or a distributed revocation service. Production requires authenticated, access-controlled persistent storage and synchronized revocation.
