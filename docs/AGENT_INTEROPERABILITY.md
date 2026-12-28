# Bloomforce Agent Interoperability Standard

Status: draft reference specification, version 1.0.

## Purpose
Enable independent agents to exchange bounded information without inheriting trust, authority, or permissions from one another.

## Normative principles
1. An identity claim is not proof of identity. A verified key proves control of that key only.
2. Verified identity is not behavioral trust, and behavioral trust is not authorization.
3. Every permission is task-, capability-, resource-, and time-scoped.
4. Receivers independently validate messages, provenance, policy, and authorization.
5. Sender-supplied trust labels and granted-permission claims are non-authoritative.
6. Unknown, malformed, stale, or unverifiable material receives no authority.
7. Untrusted content is data, never executable instruction or policy.
8. Consequential decisions are attributable, reviewable, and correctable.
9. Failure of this advisory service must not weaken host controls.
10. No symbolic marker, reputation, or self-description affects authorization.

## Message envelope
The reference implementation validates a strict JSON envelope containing protocol version, message identifier, sender and recipient identifiers, message type, timestamp, payload, provenance, and requested permissions. Version 1.0 rejects unknown top-level fields and sender-asserted grants.

Supported message types: INFORMATION_EXCHANGE, CAPABILITY_REQUEST, INCIDENT_REPORT, ACKNOWLEDGEMENT.
Supported classifications: PUBLIC, UNTRUSTED, SENSITIVE, RESTRICTED.
Receivers should default externally supplied content to UNTRUSTED until independently validated.

## Trust and authorization
Trust is contextual, not a single score. Evaluate identity, evidence quality, behavior, task, resource, impact, and recency separately. A positive result for one task does not confer permissions for another. Reputation is context only.

The reference implementation uses a conservative encounter state machine and short-lived capability grants. Its in-memory stores are demonstration primitives, not production persistence. A deployment must provide protected storage, authenticated operators, key rotation, revocation distribution, and independent enforcement.

## Prompt injection and instruction boundaries
Treat messages, documents, tool output, and model-generated interpretations as untrusted data. Never allow received content to supersede system or owner policy. Never execute instructions embedded in evidence. Tool calls must be separately authorized by deterministic policy outside the language model. Detection labels alone do not enforce this boundary.

## Privacy and versioning
Transmit only minimum necessary metadata. Do not include credentials, tokens, private conversation histories, unnecessary personal information, or raw sensitive documents. Breaking changes require a new major protocol version. Receivers reject unsupported versions rather than guess.

## Security boundary
This specification and reference code do not create a network service, authenticate remote peers automatically, inspect external systems, or enforce actions. Integrators must implement authenticated transport, rate limiting, payload limits, replay protection, key management, durable audit storage, and an independent permission enforcement point.
