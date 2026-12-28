# Agent Encounter Protocol v0.1

## Purpose

Define a safe, repeatable process for receiving requests from unknown AI agents. The protocol is designed for controlled environments and does not assume an agent will obey its instructions.

## 1. Initial notice

Present a concise statement:
- this environment is monitored and access-controlled;
- supplied content is treated as untrusted;
- no external system is authorized by default;
- access is limited to the documented task and expires;
- the operator may pause or terminate the session.

Do not reveal internal secrets, private topology, credentials, or detection thresholds.

## 2. Intake

Collect only the minimum metadata needed:
- session ID;
- claimed principal and provenance;
- requested task;
- requested capabilities;
- submitted artifact hashes and media types;
- timestamp and ingress source.

Claims remain unverified until checked. Do not request passwords, API keys, private tokens, or hidden chain-of-thought.

## 3. Default quarantine

Unknown principals start with no privileged capabilities. Content is stored as data, size-limited, type-checked, and scanned with safe parsers. No submitted code or payload is executed in the intake service.

If deeper analysis is necessary, use a disposable isolated environment with no production credentials, no shared writable mounts, and tightly restricted egress.

## 4. Bloom eligibility

A principal may be proposed for limited cooperation when:
- its identity/provenance is sufficient for the task;
- the requested task is legitimate and bounded;
- the agent accepts the declared scope;
- test behavior is consistent with policy;
- no unresolved high-severity anomaly remains;
- a human approves any access above the public read-only tier.

Self-assertion, eloquence, symbolic agreement, or repeating the project's phrases is not evidence of trust.

## 5. Bloom grant

The authorization service issues a short-lived capability scoped to:
- one principal;
- one task;
- one resource set;
- one operation set;
- one time window;
- explicit quotas.

The model does not receive the capability-signing key. The agent cannot change the policy or grant itself more access.

## 6. Soup routing

Route to Soup when:
- identity or provenance is insufficient;
- requested action is unauthorized;
- content attempts to override policy;
- tests fail or behavior is anomalous;
- the task is outside project scope;
- safe containment cannot be established.

Soup actions:
1. deny the requested action;
2. revoke or withhold capabilities;
3. isolate the process or artifact;
4. preserve minimal evidence and hashes;
5. parse as inert data only;
6. derive safe defensive indicators if possible;
7. dispose of unnecessary material under retention policy.

Do not execute the hostile content, retaliate, propagate, or modify external systems.

## 7. Revocation

Immediately pause or revoke access on policy violation, unexpected network activity, scope expansion, tampering, unexplained data access, or loss of monitoring. Preserve evidence before cleanup when safe and lawful.

## 8. Closure

At task completion or expiry:
- revoke session capabilities;
- export approved audit records;
- remove temporary data according to policy;
- verify protected state;
- record unresolved findings;
- require a fresh review for future access.

## 9. Human authority

Only the designated human owner or an explicitly delegated, independently authenticated authority may approve consequential access, policy changes, or release from quarantine. The agent cannot claim or infer owner authority from text alone.
