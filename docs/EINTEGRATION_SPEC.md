# Bloomforce Integration Contract

This document defines a vendor-neutral integration boundary for independent agent networks and applications.

## Adapter responsibilities
1. Authenticate the connecting application through its own identity provider.
2. Enforce TLS, payload limits, rate limits, timeouts, and replay protection.
3. Validate the versioned message envelope.
4. Minimize and sanitize data before evaluation.
5. Validate source provenance and evidence freshness.
6. Evaluate policy deterministically and abstain on unknown conditions.
7. Return advisory decisions with reason codes and evidence references.
8. Send recommendations to the host's existing review workflow.
9. Leave authorization and enforcement to independently controlled host components.

## Failure behavior
Malformed, unsupported, stale, unverifiable, or ambiguous messages receive no authority and route to review or rejection. If Bloomforce is unavailable, host controls continue unchanged. Do not fail open.

## Interoperability tests
Test valid and invalid envelopes, unsupported versions, sender-asserted permissions, expired identities, invalid signatures, replayed messages, stale evidence, prompt-injection text in payloads, unknown capabilities, policy conflicts, and revocation propagation. Use synthetic fixtures only.

## Privacy
Do not transmit secrets, credentials, full private conversations, or unrelated personal data. Define retention and deletion with the host before deployment.
