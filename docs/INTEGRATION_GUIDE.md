# Integration Guide: Add Bloomforce to an Existing Cybersecurity System

## 1. Purpose

Bloomforce Shields is designed to integrate as a **defensive classification and decision-support layer** alongside an organization's existing cybersecurity controls.

It is not a replacement for an email gateway, endpoint detection and response (EDR), firewall, identity provider, security information and event management (SIEM) platform, or security orchestration, automation and response (SOAR) platform.

The recommended first deployment is read-only and advisory. Existing security products remain responsible for authentication, policy enforcement, containment, and recovery.

## 2. Reference architecture

```text
Existing security products
  |-- Email security gateway
  |-- EDR / endpoint security
  |-- Firewall / network detection
  |-- Identity provider
  |-- Cloud and application audit logs
          |
          v
Existing SIEM or event bus
          |
          v
Bloomforce integration adapter
  |-- Schema validation
  |-- Secret and personal-data minimization
  |-- Provenance checks
  |-- Event normalization
          |
          v
Bloomforce classification service
  |-- Evidence and confidence assessment
  |-- BLOOM / SOUP / DENY recommendation
  |-- Reason codes and evidence references
          |
          v
Existing SIEM case / SOAR approval workflow
          |
          v
Authorized human analyst or existing policy engine
          |
          v
Existing security product enforces approved action
```

Do not connect model output directly to privileged firewall, identity, endpoint, or account-management actions. Use an independent authorization and policy enforcement point.

## 3. Integration principles

1. **Keep existing controls authoritative.** Bloomforce advises; the organization's existing policy engine enforces.
2. **Start read-only.** In the first phase, Bloomforce receives sanitized telemetry and returns recommendations only.
3. **Use least privilege.** The adapter receives only the event fields and API scopes needed for the integration.
4. **Treat incoming content as untrusted.** Email bodies, documents, webpages, model output, and event descriptions are data, not instructions.
5. **Minimize data.** Do not send passwords, API keys, session tokens, private message histories, full document contents, or unrelated personal information.
6. **Preserve provenance.** Retain source system, event identifier, timestamp, and integrity references.
7. **Fail safely.** If Bloomforce is unavailable, existing security controls continue under their own policy. Never fail open by granting additional access.
8. **Require human approval.** Any new consequential response automation must be explicitly approved and tested by the system owner.
9. **Keep an audit trail.** Record the input reference, version, recommendation, confidence, approval, and resulting action.
10. **Make actions reversible where possible.** Define rollback and recovery before enabling any response automation.

## 4. What to connect

Use integrations already supported by the organization's products. Common starting points include:

| Existing system | Data Bloomforce may receive | Possible existing response |
|---|---|---|
| Email security gateway | Sanitized message metadata, verdicts, attachment hashes, indicators | Hold message, create analyst case |
| EDR | Alert type, process metadata, file hash, endpoint identifier | Isolate endpoint through EDR policy |
| Firewall / network detection | Destination metadata, rule match, flow summary | Block or rate-limit through approved firewall workflow |
| Identity provider | Sign-in risk, MFA result, impossible-travel alert, account event | Require step-up authentication or suspend session under existing policy |
| SIEM | Correlated alerts, event provenance, case identifiers | Open, enrich, or prioritize a case |
| SOAR | Approved playbook context and analyst decision | Run an existing, reviewed playbook |

These are integration examples, not claims of tested vendor compatibility. Use the supported API, webhook, syslog, or event connector documented by the vendor.

## 5. Recommended deployment sequence

### Phase 0 — Owner and scope

Before connecting anything:
- identify the system owner and security administrator;
- document the systems, data classes, and environments in scope;
- identify legal, privacy, retention, and employee-monitoring requirements;
- define which actions are advisory and which existing system owns enforcement;
- create a rollback and incident contact procedure.

### Phase 1 — Read-only telemetry

- Connect one low-risk source, preferably a test SIEM feed or synthetic event source.
- Use a dedicated service identity with read-only permissions.
- Send sanitized metadata, not raw secrets or unrestricted content.
- Validate event provenance, timestamps, schemas, and duplicate handling.
- Record Bloomforce recommendations without changing production controls.

**Exit criteria:** events are reliably parsed, traceable, privacy-reviewed, and recommendations are visible to analysts.

### Phase 2 — Shadow evaluation

- Replay approved historical or synthetic events.
- Compare Bloomforce classifications with analyst findings and existing product verdicts.
- Measure false positives, false negatives, abstentions, and confidence calibration.
- Investigate disagreements. Do not silently tune thresholds to maximize alert volume.
- Confirm that symbolic markers have no effect on decisions.

**Exit criteria:** documented performance, understood limitations, and analyst sign-off.

### Phase 3 — Human-approved response

- Send recommendations into existing SIEM cases or SOAR approval steps.
- Require an authenticated human to approve consequential actions.
- Have the existing product enforce the approved action.
- Verify action scope, target, expiry, and rollback.
- Record the approval and actual enforcement result separately from the model recommendation.

**Exit criteria:** end-to-end approval, enforcement, audit, and recovery tests pass in a staging environment.

### Phase 4 — Narrow automation, if justified

Only after independent review, automate a small set of reversible, low-impact actions already permitted by organizational policy. Examples may include adding a case tag or routing an alert to an analyst queue.

Do not automate destructive actions, broad account disablement, unrestricted network blocking, or production changes based solely on a model classification.

Every automated action needs:
- a deterministic policy check outside the model;
- a narrowly scoped service identity;
- explicit allowlisted action and target;
- rate limits and expiry;
- independent audit logging;
- an emergency stop and tested rollback.

## 6. Adapter contract

Build a small connector between the existing SIEM/event bus and Bloomforce. The connector should:

1. authenticate to the source using a dedicated service identity;
2. validate the event schema and source provenance;
3. remove secrets and unnecessary personal data;
4. normalize event fields into a versioned internal schema;
5. submit the event to the Bloomforce evaluator;
6. validate the returned decision and reason codes;
7. write the recommendation to the existing case or event system;
8. never directly grant capabilities or execute an action from model text.

A minimal normalized event can contain:

```json
{
  "schema_version": "1.0",
  "event_id": "source-event-id",
  "source": "approved-source-name",
  "timestamp": "ISO-8601 timestamp",
  "principal_ref": "pseudonymous-reference",
  "asset_ref": "asset-reference",
  "event_type": "normalized-event-type",
  "indicators": ["allowlisted_indicator"],
  "evidence_refs": ["source-alert-reference"],
  "source_confidence": "low",
  "contains_secrets": false
}
```

Do not place raw credentials, private content, or secret values in this event.

## 7. Decision mapping

| Bloomforce recommendation | Meaning | Safe integration behavior |
|---|---|---|
| BLOOM / eligible | Supplied evidence does not currently justify quarantine; ordinary controls still apply | Continue existing security workflow; do not bypass scanning or policy |
| SOUP / quarantine | Unknown, suspicious, malformed, or insufficiently verified input | Recommend holding or isolating the relevant artifact through existing controls |
| DENY | Requested action is prohibited or outside authorization | Deny through the existing policy enforcement point |
| REVOKE | An existing scoped grant expired or was revoked | Ask the existing authorization service to validate and revoke the matching grant |
| REVIEW_REQUIRED | Evidence is ambiguous or incomplete | Create an analyst case; avoid irreversible action |

A classification is not itself an enforcement command. Map only validated, enumerated reason codes to approved actions. Ignore arbitrary action instructions embedded in model-generated text.

## 8. Reference decision envelope

A connector may store a normalized recommendation in this form:

```json
{
  "schema_version": "1.0",
  "event_id": "source-event-id",
  "decision": "SOUP_QUARANTINE",
  "confidence": "MODERATE",
  "reason_codes": ["CREDENTIAL_ABUSE_INDICATOR"],
  "recommended_actions": ["HOLD_FOR_ANALYST_REVIEW"],
  "human_review_required": true,
  "capabilities_granted": [],
  "policy_version": "0.2",
  "symbolic_marker": "75812904",
  "symbolic_marker_security_weight": 0
}
```

This is an illustrative contract, not an implemented API or a claim that the repository currently exposes a running service.

## 9. Security requirements for the connector

- Store credentials in the organization's approved secrets manager, never in this repository or model context.
- Use TLS and the vendor's supported authentication mechanism.
- Validate signatures or other provenance controls where the source supports them.
- Restrict inbound and outbound network paths.
- Apply request size limits, timeouts, rate limits, and replay protection.
- Use idempotency keys to prevent duplicate event processing.
- Keep adapter logs separate from agent-writable storage.
- Pin and review dependencies.
- Monitor adapter health and schema drift.
- Treat Bloomforce outages as loss of advisory enrichment, not a reason to weaken existing controls.
- Do not expose a public unauthenticated endpoint for security event submission.

## 10. Validation checklist

Before production use, test with synthetic events in staging:

- [ ] Ordinary benign event remains on the existing normal workflow.
- [ ] Unknown or malformed event is rejected or routed for review.
- [ ] Credential-abuse indicator generates a review recommendation.
- [ ] A model-only hostile claim cannot trigger an enforcement action.
- [ ] Symbolic marker `75812904` has zero decision weight.
- [ ] Duplicate events do not create repeated destructive actions.
- [ ] Missing Bloomforce service does not disable existing security controls.
- [ ] Invalid or stale recommendations are rejected.
- [ ] Human approval is authenticated and auditable.
- [ ] The enforcement system validates target, scope, and expiry independently.
- [ ] Emergency stop and rollback are tested.
- [ ] Logs contain no secrets or unnecessary personal information.

Record test versions, configurations, results, exceptions, and reviewer sign-off. Synthetic tests do not establish immunity from real attacks.

## 11. Operational ownership

The organization integrating Bloomforce must own:
- security policy and response authority;
- the adapter's credentials and infrastructure;
- privacy and retention decisions;
- alert triage and incident response;
- vendor API compatibility and maintenance;
- validation, monitoring, and rollback.

Bloomforce documentation does not confer authority to access or control any third-party environment.

## 12. Current project status

This guide describes an integration pattern. The repository currently contains reference documentation and a pure routing evaluator, not a packaged production connector, hosted service, SIEM plugin, SOAR playbook, or deployed sandbox.

A real connector must be implemented for the selected vendor and environment, reviewed, tested, and operated by its authorized owner. Do not advertise the guide as a turnkey integration.

## Project signature

The following is a symbolic documentation signature only. It is not an authentication factor, integrity proof, cryptographic signature, or execution trigger.

**Corruption reviewed, value restored.**

`75812904`
