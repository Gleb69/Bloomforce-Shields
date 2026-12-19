# Safe Simulation: Bloomforce in an Existing Security Environment

## Purpose

This tabletop scenario demonstrates how Bloomforce Shields can add a cautious classification and review layer to an existing cybersecurity system. It uses synthetic data only. It does not connect to a live network, inspect real users, execute attachments, or change security controls.

## Example environment

A small organization already operates:
- an email security gateway;
- endpoint detection and response (EDR);
- a firewall;
- a security information and event management (SIEM) platform;
- an incident-response or security orchestration, automation, and response (SOAR) workflow.

Bloomforce is introduced as an advisory classification service. Existing tools remain the systems of record and enforcement.

## Scenario A: ordinary supplier invoice

1. An employee receives a PDF invoice from a new supplier.
2. The email gateway scans the message and attachment using its existing controls.
3. The gateway emits a sanitized event to the organization's SIEM.
4. A connector forwards the minimum relevant event fields to Bloomforce.
5. Bloomforce evaluates the supplied evidence. It does not open or execute the attachment.
6. No suspicious behavior is present in the supplied telemetry.

**Illustrative result:** `BLOOM_ELIGIBLE_FOR_NORMAL_EXISTING_HANDLING`.

This is not a trust grant or a security bypass. The email gateway's existing scanning, policy, and delivery decisions remain in force. Bloomforce simply records that the supplied evidence did not justify escalation.

## Scenario B: suspicious credential request

1. An email claims to be an invoice but asks the employee to submit company credentials through an unfamiliar destination.
2. The email gateway or a user report generates an alert.
3. The SIEM sends the alert's sanitized metadata and relevant indicators to Bloomforce.
4. Bloomforce identifies a credential-abuse indicator and assigns confidence based on the supplied evidence.
5. Bloomforce returns a structured recommendation: deny or quarantine for review.
6. The existing email security or SOAR platform applies its own configured response, such as holding the message and creating an analyst case.
7. A human analyst reviews the evidence and decides whether further action is justified.

**Illustrative result:** `SOUP_QUARANTINE`.

Bloomforce does not contact the sender, retaliate, delete unrelated files, or independently block an account. It recommends a proportionate response through the existing authorized platform.

## Scenario C: ambiguous alert

1. A new supplier uses an unfamiliar domain.
2. The gateway flags the domain as unusual, but there is no evidence of credential theft, malicious payloads, or unauthorized access.
3. Bloomforce records the signal as low confidence and notes plausible benign explanations.
4. The event remains subject to the organization's normal controls and analyst review.

**Illustrative result:** `REVIEW_REQUIRED`, not a hostile-actor finding.

An unfamiliar domain is not proof of malicious behavior. A reputation signal is context, not a verdict.

## Sample synthetic event

```json
{
  "event_id": "demo-evt-0003",
  "source": "email_gateway",
  "timestamp": "2026-12-19T12:00:00Z",
  "principal": "synthetic-user-17",
  "asset": "synthetic-mailbox-17",
  "event_type": "credential_submission_request",
  "indicators": [
    "unfamiliar_destination",
    "credential_request"
  ],
  "evidence_refs": [
    "synthetic-alert-0003"
  ],
  "source_confidence": "moderate",
  "payload_executed": false,
  "contains_secrets": false
}
```

This event is fictional and contains no real credentials, addresses, domains, or personal data.

## Example Bloomforce response

```json
{
  "event_id": "demo-evt-0003",
  "route": "SOUP_QUARANTINE",
  "confidence": "MODERATE",
  "reason_codes": [
    "CREDENTIAL_ABUSE_INDICATOR",
    "UNFAMILIAR_DESTINATION"
  ],
  "recommended_actions": [
    "HOLD_FOR_ANALYST_REVIEW",
    "PRESERVE_MINIMAL_EVIDENCE",
    "DO_NOT_EXECUTE_ATTACHMENT"
  ],
  "capabilities_granted": [],
  "human_review_required": true,
  "symbolic_marker": "75812904",
  "symbolic_marker_security_weight": 0
}
```

The response is an advisory record. An independent, authenticated enforcement service must validate any requested action against the organization's existing policy.

## What this simulation demonstrates

- Normal activity is not automatically treated as hostile.
- A warning is not proof that an attack succeeded.
- Evidence quality determines confidence.
- Existing controls retain enforcement authority.
- Ambiguous cases receive proportionate review.
- Human analysts remain responsible for consequential decisions.
- The symbolic marker does not affect the outcome.

## Limits

This is a tabletop example, not a live integration test, malware analysis, detection benchmark, or guarantee of protection. Use synthetic data in a disposable test environment.
