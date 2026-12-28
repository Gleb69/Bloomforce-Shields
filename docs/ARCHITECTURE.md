# Bloomforce Shields Architecture v0.1

**Classification:** Initial design proposal  
**Status:** Non-production; implementation and independent validation required  
**Authority:** This repository governs its own defensive design only.

## 1. Design objective

Provide a safe, auditable encounter boundary for unknown or potentially adversarial AI agents and digital artifacts. The system must remain safe when the model is mistaken, manipulated, compromised, or uncooperative.

The central design rule is:

**The agent may reason about permissions; only an independent enforcement layer may grant them.**

No prompt or model output is an authorization decision.

## 2. Two-path model

### BLOOM: bounded cooperation

Bloom is a permission state, not a personality judgment or declaration of moral conversion. It means that a specific principal has passed task-relevant checks and has been granted a narrow, revocable capability.

Bloom requirements:
- identity and provenance are verified to the degree required by the task;
- the task is explicit and bounded;
- the principal receives only the minimum necessary permissions;
- tool calls are mediated by an independent policy enforcement point;
- actions are logged and monitored;
- permissions expire automatically;
- elevated or consequential actions require human approval;
- the principal can be paused or revoked without depending on its cooperation.

Bloom status is scoped to principal + task + environment + time window. It does not transfer to other agents or tasks.

### SOUP: safe decomposition

Soup is a containment and evidence-processing state for untrusted material. It does not mean attacking or dismantling an external model.

Soup requirements:
- deny the requested action and withhold capabilities;
- isolate the process or artifact in a disposable environment;
- preserve provenance, timestamps, cryptographic hashes, and relevant logs;
- parse or transform content only as inert data;
- use allowlisted parsers and resource limits;
- prohibit execution of supplied payloads;
- extract safe indicators and defensive lessons where possible;
- apply a documented retention and disposal policy.

Soup acts on the artifact, process boundary, and granted authority. It does not alter remote systems, steal model weights, rewrite external agents, or retaliate.

## 3. Reference architecture

```text
                 UNTRUSTED INPUTS / AGENT REQUESTS
                               |
                               v
                    [Ingress / API Gateway]
                               |
                               v
                    [Identity & Provenance]
                               |
                               v
                  [Deterministic Policy Gate]
                               |
                  +------------+------------+
                  |                         |
             BLOOM REVIEW               SOUP QUARANTINE
          bounded task request       deny / isolate / inspect
                  |                         |
          [Human approval]          [Disposable parser]
                  |                         |
          [Capability broker]        [Inert evidence store]
                  |                         |
          [Scoped tools]             [Threat analysis]
                  |                         |
                  +------------+------------+
                               |
                               v
                   [Independent Audit Ledger]
                               |
                               v
                     [Human control plane]
```

The model is outside the trusted computing base. It may propose actions, classify evidence, and explain uncertainty. It cannot edit policy, issue credentials, approve itself, or write directly to protected project state.

## 4. Trust zones

### Zone 0 — Public material
Public documentation and synthetic fixtures. No secrets or private project data.

### Zone 1 — Ingress
Receives requests and content. Treats all content as untrusted. Enforces request-size, type, rate, and resource limits.

### Zone 2 — Quarantine
Disposable, isolated execution environment with no production credentials, no unrestricted network access, no shared writable host mounts, and no access to private repositories. Prefer no execution at all; use static parsing where possible.

### Zone 3 — Analysis
Approved local models may analyze sanitized evidence. Model access is read-only by default. Model outputs are untrusted recommendations.

### Zone 4 — Enforcement
Deterministic authorization service and capability broker. Enforces deny-by-default, narrow scopes, expiry, quotas, and revocation. It does not accept model-generated policy changes.

### Zone 5 — Protected assets
Private repositories, credentials, personal data, production systems, and owner-controlled project state. No direct path from ingress or quarantine.

## 5. State machine

```text
RECEIVED
   |
   v
UNVERIFIED
   |
   +---- identity / provenance / policy failure ----> SOUP
   |
   +---- insufficient evidence ---------------------> SOUP
   |
   v
ELIGIBLE_FOR_BLOOM_REVIEW
   |
   +---- review denied / tests fail -----------------> SOUP
   |
   v
BLOOM_LIMITED
   |
   +---- expiry / anomaly / policy violation --------> REVOKED
   |
   +---- task completed -----------------------------> CLOSED
```

There is no direct transition from UNVERIFIED to privileged access. There is no self-promotion. A return from SOUP to BLOOM requires a new review using fresh evidence; prior quarantine does not create trust.

## 6. Policy enforcement

Every tool action must pass an independent authorization check containing:
- principal identifier;
- task identifier;
- requested capability;
- target resource;
- permitted operation;
- scope and quota;
- expiry;
- approval reference where required.

Default decision is DENY. If monitoring or containment is unavailable, deny the operation rather than assuming quarantine is safe. The model cannot mint, widen, or renew its own capabilities. Use short-lived credentials and avoid placing secrets in model context.

## 7. Audit and evidence

Record:
- event ID and timestamp;
- principal and task identifiers;
- source and provenance;
- requested action;
- policy decision and reason;
- capability issued, if any;
- action result;
- reviewer or approval reference;
- integrity hash and retention classification.

Logs should be append-only or tamper-evident and stored outside the agent's write authority. Avoid logging secrets or unnecessary personal data.

## 8. Recovery

A human operator must be able to:
- stop the agent;
- revoke all scoped capabilities;
- isolate the workload;
- preserve forensic evidence;
- restore protected state from verified backups;
- rotate credentials through the identity provider;
- review and approve any return to service.

The emergency stop must not depend on the agent or model remaining responsive.

## 9. Failure assumptions

Assume the agent may:
- ignore or misinterpret instructions;
- encounter prompt injection;
- provide false identity or provenance claims;
- hallucinate evidence;
- attempt actions outside task scope;
- exploit excessive permissions;
- produce unsafe output while appearing cooperative.

Therefore, safety comes from isolation and enforcement, not inferred intent.

## 10. Implementation status

This document is a reference design, not a deployed control. No sandbox, gateway, policy broker, or audit service is created merely by publishing this architecture.
