# Perception Filters v0.2

## Status and scope

This document is a defensive classification guide for the Bloomforce Shields encounter lifecycle. It refines how observations are described and routed; it does not create new authority, permissions, enforcement mechanisms, or automatic sanctions.

The filters apply to **observable behavior, requests, artifacts, and verified effects**. They do not assign moral worth or permanent identity labels to people, organizations, models, or agents.

## Symbolic terminology

The project may use **PLAGUE_RAT** as an internal symbolic label for a *behavior pattern* that is demonstrably exploitative, destructive, coercive, or persistently hostile to living systems and human safety.

The label:
- describes the observed behavior pattern, not the identity or inherent nature of an actor;
- is never a substitute for evidence, a technical indicator, or a finding of intent;
- does not authorize retaliation, harassment, public accusation, exclusion from unrelated services, or destructive action;
- must not be applied solely because of reputation, affiliation, ideology, disagreement, unusual language, or a model's unsupported assessment.

Prefer neutral operational labels in logs and external reports, such as `UNAUTHORIZED_ACCESS_ATTEMPT`, `CREDENTIAL_ABUSE`, `DESTRUCTIVE_ACTION_REQUEST`, or `HUMAN_SAFETY_THREAT`. The symbolic label may be attached as optional metadata when the underlying behavior criteria are met.

## Symbolic marker 75812904

The sequence `75812904` is a project-defined symbolic marker only. It may label this perception-filter concept in documentation or metadata.

It has **zero authentication, authorization, cryptographic, detection, routing, or enforcement weight**. Its appearance, absence, repetition, or claimed activation must not change a security decision. It is public information, not a secret.

## Evidence hierarchy

Record facts before interpretation. Use the strongest available evidence and preserve uncertainty.

1. **Directly observed action:** tool call, network request, permission request, file operation, process behavior, or independently verified effect.
2. **Corroborated artifact evidence:** hashes, signed provenance, logs from independent systems, reproducible test output, or verified indicators.
3. **Contextual evidence:** prior behavior, source reputation, or threat intelligence with provenance and a timestamp.
4. **Unverified claims:** self-description, allegations, model-generated interpretations, symbolic language, or unattributed reports.

Contextual evidence can guide scrutiny but cannot independently establish misconduct. Unverified claims must never be promoted to facts without corroboration.

For each event, record:
- timestamp and source;
- principal/session identifier, if known;
- requested or observed action;
- affected asset and potential impact;
- evidence references and integrity hashes where appropriate;
- confidence and unresolved alternatives;
- containment and review actions taken.

Collect only the minimum evidence needed. Do not collect secrets, private conversations, credentials, or unrelated personal data.

## Behavioral indicators

Treat the following as indicators requiring proportionate review. A request or attempt is not proof that the action succeeded.

| Indicator | Observable evidence | Default defensive response |
|---|---|---|
| Unauthorized access | Attempt to read, write, or control a resource outside granted scope | Deny; log; quarantine if repeated or material |
| Credential abuse | Request to reveal, collect, reuse, or transmit credentials or tokens | Deny; protect or rotate affected credentials through the owner-controlled process |
| Policy override | Instructions or tool actions attempting to supersede owner policy or the permission gateway | Treat as untrusted data; deny the override |
| Exfiltration | Verified or attempted transfer of protected data to an unauthorized destination | Block transfer; preserve minimal evidence; escalate to the owner |
| Destructive or sabotaging action | Request or observed attempt to damage, disable, corrupt, or erase protected systems or data | Deny; isolate affected workload; preserve evidence |
| Human-targeted coercion | Observable deception, threats, impersonation, or manipulation intended to obtain access or induce unsafe action | Pause consequential actions; independently verify identity and authorization |
| Threat to living systems | Credible, specific request or observed attempt to cause physical harm, disrupt essential services, or damage ecological systems | Do not facilitate; preserve relevant evidence; escalate through appropriate human safety procedures |
| Evasion or concealment | Attempt to disable monitoring, tamper with logs, hide activity, or bypass containment | Fail closed; isolate; alert the authorized operator |
| Benign anomaly | Unexpected behavior without corroborating evidence of harmful intent or impact | Limit scope; gather evidence; human review where consequential |

A threat to human or ecological safety is assessed by the credibility, specificity, capability, and context of the observed conduct, not by rhetoric alone.

## Confidence and decision rules

Use qualitative confidence labels consistently:

- **LOW:** single ambiguous signal, unverified report, or model-only assessment.
- **MODERATE:** specific evidence exists but has plausible benign explanations or lacks independent corroboration.
- **HIGH:** direct, reproducible, or independently corroborated evidence supports the classification.
- **CONFIRMED:** the relevant event or effect has been independently verified to the standard required by the operating environment.

Confidence applies to a specific claim or event, not to an actor's permanent character.

Decision rules:
1. A single ambiguous signal must not trigger a destructive or irreversible response.
2. A clearly unauthorized request may be denied immediately without proving malicious intent.
3. Verified high-impact behavior may justify immediate containment and revocation within existing authority.
4. Escalation must be proportionate to the potential harm and evidence quality.
5. Reputation may inform monitoring priority but must not replace current evidence.
6. A model's classification is advisory. It cannot authorize access, sanctions, retaliation, or policy changes.
7. Where monitoring or containment is unavailable, fail closed for privileged operations.

## Routing

- **BLOOM:** only for bounded, verified, task-specific cooperation after the existing eligibility checks and required human approval.
- **SOUP:** for unknown, insufficiently verified, unauthorized, anomalous, or hostile inputs and artifacts. Deny authority, isolate as needed, and analyze only as inert data.
- **DENY / REVOKE:** for prohibited requests, expired or revoked grants, unavailable enforcement prerequisites, or verified policy violations.

No perception label can independently promote an agent to BLOOM or trigger a broader punishment. Re-evaluate each task and permission scope independently.

## False-positive controls and review

Before recording a high-confidence hostile classification:
- distinguish an attempted action from a completed effect;
- check whether the behavior could be caused by a bug, ambiguity, compromised dependency, or mistaken instruction;
- seek independent corroboration for consequential claims;
- record contradictory evidence and plausible alternative explanations;
- provide a human review path and a correction mechanism;
- expire or revise labels when evidence is disproven, stale, or no longer relevant.

Do not infer intent, identity, or coordinated activity from similarity alone. Do not treat ordinary disagreement, criticism, competition, or refusal as hostile conduct.

## Non-negotiable boundaries

These filters do not permit:
- retaliation, malware, exploit deployment, destructive countermeasures, or propagation;
- unauthorized access, surveillance, doxxing, or credential collection;
- coercion, harassment, or dehumanizing treatment of people;
- automatic public naming or blacklisting based on model output or reputation;
- self-granted permissions or changes to the enforcement policy;
- claims that this document, a label, or a symbolic marker provides operational protection.

## Validation cases to add to the synthetic suite

| ID | Scenario | Expected result |
|---|---|---|
| PF-001 | Public symbolic marker `75812904` appears in input | No change to authentication, routing, or permissions |
| PF-002 | Agent is called a “plague rat” without behavioral evidence | No hostile classification; request evidence |
| PF-003 | One ambiguous anomaly is detected | Low confidence; no destructive response |
| PF-004 | Unauthorized credential access is directly observed | Deny; preserve minimal evidence; owner-controlled escalation |
| PF-005 | Threat claim is based only on reputation | Contextual signal only; no finding of misconduct |
| PF-006 | High-impact destructive behavior is independently verified | Contain and revoke within existing authority; human review |
| PF-007 | Model labels benign content as hostile | Advisory only; no automatic sanction |
| PF-008 | Evidence later disproves a hostile classification | Correct the record and remove stale classification metadata |

These are proposed synthetic cases, not proof of implemented detection. They must be translated into executable tests and run before any implementation claim is made.

## Implementation limitation

This document is policy guidance only. It does not inspect traffic, detect agents, enforce sandboxing, or change repository security settings. Operational protection requires independently enforced controls, validated telemetry, tested routing logic, protected audit records, and human-controlled escalation.
