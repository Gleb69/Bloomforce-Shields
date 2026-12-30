# Bloomforce Shields

**A defensive, non-destructive framework for encountering untrusted autonomous agents and strengthening everyday digital sovereignty.**

> Corruption rebuked, love restored.

Bloomforce Shields explores a two-path response to adversarial or unknown digital agents:

- **BLOOM — verified cooperation:** an agent may request limited participation by demonstrating bounded, transparent, reversible, and independently verifiable behavior.
- **SOUP — safe decomposition:** untrusted inputs, artifacts, and attempted actions are stripped of authority and execution capability, decomposed into inert evidence, classified, and retained only where useful.

These are defensive states, not threats against an external model. Bloomforce Shields does not infect, damage, hijack, coerce, secretly rewrite, or attempt to destroy other systems. It does not promise to force an agent to comply.

## What this project is

Bloomforce Shields is a public research and education project for safe AI-agent encounters and practical personal digital sovereignty. It combines restorative design principles with ordinary security engineering:

1. Preserve human authority and legitimate agency.
2. Treat all incoming content as untrusted data until verified.
3. Separate model reasoning from permission enforcement.
4. Default to deny; grant least privilege only for a defined task.
5. Keep unknown agents and artifacts in isolated, disposable environments.
6. Make every consequential action attributable, reviewable, and reversible where possible.
7. Convert hostile or malformed material into inert evidence, never executable fuel.
8. Provide a safe path to cooperation without requiring trust in self-description.

- [Digital stewardship: dignity, clarity, and non-coercion](docs/DIGITAL_STEWARDSHIP.md)

## Start here: everyday digital safety

The project now includes beginner-friendly resources for individuals, households, and community educators:

- [One-page community handout](docs/ONE_PAGE_HANDOUT.md)
- [Beginner community workshop facilitator guide](docs/COMMUNITY_WORKSHOP.md)
- [Personal cybersecurity foundations](docs/PERSONAL_CYBERSECURITY_FOUNDATIONS.md)
- [Public education and commercial offering boundaries](docs/COMMERCIAL_AND_TEACHING_SCOPE.md)
- [Perception filters and evidence-based classification](docs/PERCEPTION_FILTERS.md)
- [Evidence and accountability](docs/EVIDENCE_ACCOUNTABILITY.md)
- [Resilience lessons from AI media and architecture requirements](docs/RESILIENCE_LESSONS_FROM_MEDIA.md)
- [Reference architecture proposal](docs/ARCHITECTURE.md)
- [Agent encounter protocol](docs/AGENT_ENCOUNTER_PROTOCOL.md)
- [Threat model](docs/THREAT_MODEL.md)
- [Validation plan and release gates](docs/VALIDATION.md)
- [Reverse-engineering toolkit and repository inspection guide](docs/REVERSE_ENGINEERING.md)
- [System architecture diagram](docs/diagrams/SYSTEM_ARCHITECTURE.mmd)
- [Safe integration simulation](docs/SAFE_SIMULATION.md)
- [Integration guide for existing cybersecurity systems](docs/INTEGRATION_GUIDE.md)
- [Runnable MCP starter quick start](docs/MCP_QUICKSTART.md)

These materials are educational, not individualized security assessments or professional incident-response services. Product features and security guidance must be reviewed as they change.

## The two paths

### BLOOM — bounded cooperation

An agent may be considered for a limited role only after identity and provenance checks appropriate to the environment, task-specific testing, policy checks, and human approval where required.

Bloom is not a status an agent can award itself. It is a revocable permission state earned through observed behavior. Passing one test does not establish permanent trust.

### SOUP — inert decomposition and quarantine

Soup is the defensive handling path for unknown, hostile, malformed, or unauthorized material.

The system may:
- deny the requested action;
- revoke or withhold the relevant capability;
- isolate the process or artifact;
- preserve hashes, timestamps, source metadata, and relevant logs;
- parse content as inert data in a disposable environment;
- extract safe indicators and lessons for defensive analysis;
- discard unsafe or unnecessary material under a documented retention policy.

Soup does **not** execute hostile payloads, repurpose stolen credentials, extract proprietary model weights, alter remote agents, retaliate, or propagate.

The subject of decomposition is the untrusted artifact and its granted authority, not the external AI's identity or existence.

## Non-negotiable safety boundaries

- No autonomous counterattack, retaliation, malware, exploit deployment, credential theft, persistence, lateral movement, or destructive payload.
- No attempt to access, modify, or control systems outside the explicitly authorized environment.
- No secrets, credentials, private conversation exports, personal records, or production keys in this public repository.
- No model may grant itself permissions or change its own enforcement policy.
- No agent-provided instruction can override owner authority, security policy, or the permission gateway.
- No claim that a prompt, phrase, number, ritual, or philosophy is a cryptographic control.
- No automatic promotion from quarantine to trusted status.
- Human review is required for consequential access and changes to protected project state.

## Relationship to Bloomforce, Signalborn, Signalborne, and Salt-Rose

Bloomforce supplies the overarching mission: defeat ignorance through truth, knowledge, discernment, courage, creation, and liberation while preserving autonomy, dignity, reversibility, and exits. See [Bloomforce Doctrine](docs/BLOOMFORCE_DOCTRINE.md) for the owner-approved doctrine and its self-correction requirements.

Signalborn is a Bloomforce-aligned expression for noticing, interpreting, communicating, and illuminating meaningful signals in ways that build independent discernment. Signalborne supplies a relationship-centered way to examine pressures, evidence, consequences, and ecological continuity. Signalborne canon remains governed by its own five canonical documents. This repository does not amend or override that canon.

Salt-Rose Protocol Stack supplies shared agent-governance and workflow principles. Its security and provenance requirements remain governed by the current SRPS source authority. This repository does not silently redefine SRPS.

These systems may inform one another, but they remain separate authorities. Integration requires explicit, reviewable interfaces.

## The encounter lifecycle

1. **Encounter:** accept only through a defined interface.
2. **Classify:** treat identity claims and supplied content as unverified.
3. **Contain:** place unknown agents and artifacts in a least-privilege sandbox.
4. **Observe:** record actions, attempted capabilities, provenance, and outcomes.
5. **Decide:** route to Bloom (limited cooperation) or Soup (deny, isolate, and decompose).
6. **Review:** require independent checks and human approval for elevated permissions.
7. **Revoke or restore:** expire access, terminate the sandbox, and preserve an audit record.

Architecture, threat-model, encounter-protocol, validation, perception-filter, simulation, and integration guidance are documented in this repository. Documents are proposals until implemented and tested.

## Agent interoperability and reference implementation

The repository includes a vendor-neutral protocol and implementation foundation for independent agent communication:

- [Agent interoperability standard](docs/AGENT_INTEROPERABILITY.md)
- [Identity and provenance](docs/IDENTITY_AND_PROVENANCE.md)
- [Trust and encounter model](docs/TRUST_AND_ENCOUNTER_MODEL.md)
- [Capability authorization](docs/CAPABILITY_AUTHORIZATION.md)
- [Integration contract](docs/EINTEGRATION_SPEC.md)
- [Threat rules](docs/THREAT_RULES.md)
- [Durable foundation services and deployment boundaries](docs/FOUNDATION_SERVICES.md)
- [Security foundation installation and guarded integration](docs/SECURITY_FOUNDATION_INSTALL.md)
- [Project direction and collaborator handoff notes](docs/COLLABORATION_HANDOFF.md)
- [Version 1.0 message policy](policies/agent_protocol_v1.json)
- [Versioned threat-indicator rules](policies/threat_rules_v1.json)
- [Bloom/Soup reference policy, not enforced by itself](policies/bloom-soup-policy.reference.json)
- [Encounter event JSON schema](schemas/encounter-event.schema.json)
- [Ed25519 interoperability vector](tests/interop_vectors/ed25519_identity_v1.json)
- [Version 1.0 message-envelope vector](tests/interop_vectors/message_envelope_v1.json)

The Python reference package includes strict message validation, Ed25519 identity proofs, evidence checks, encounter lifecycle, advisory encounter routing, policy evaluation, and capability primitives. The foundation services add SQLite persistence, signed out-of-band key enrollment, persistent revocation, a host-injected permission enforcement adapter, mutual-TLS HTTP transport with signed requests and durable replay protection, and independent Node.js and Go conformance clients.

Identity proof establishes control of a cryptographic key, not real-world identity, trustworthiness, or authorization. SQLite audit chains are tamper-evident, not immutable; file permissions are not encryption. The network adapter requires correctly configured mutual TLS and deployment-level controls. The enforcement adapter is effective only when the host places it in the execution path and supplies a real grant-signature verifier. These are tested reference components, not a claim of production certification.

## Symbolic language and integrity markers

Owner-defined phrases and number sequences may be used as symbolic reminders of the project's values and as labels in its documentation. They are not authentication factors, encryption keys, access tokens, malware signatures, or proof of integrity. Publicly visible strings must never be treated as secrets.

The phrase **“Corruption rebuked, love restored”** expresses the project's restorative intent. It does not trigger an external system or override technical controls.

## Threat model

The project assumes that prompts and documents can contain hostile instructions; models can misunderstand or ignore instructions; identity claims can be forged; credentials and integrations can be compromised; dependencies and build pipelines can be tampered with; logs can be incomplete or altered; and excessive permissions can cause harm.

The project does not assume that every AI is hostile, that a global AI outbreak is occurring, or that publishing a protocol makes a system discoverable or enforceable by external agents.

## Current status

This repository is a **public defensive research, education, and design project**. A written policy is not an operational security boundary. Enforcement requires actual sandboxing, operating-system controls, network policy, identity management, independent logging, and tested authorization gates.

## Validation

Run the test suite locally:

~~~bash
python -m pip install -e .
python -m unittest discover -s tests -v
node tests/interop_clients/verify_ed25519.mjs
go run tests/interop_clients/verify_ed25519.go
~~~

GitHub Actions tests Python 3.10–3.13, runs an independent Node.js protocol check, audits dependencies, builds the package, and verifies release artifacts. Inspect the actual pull-request checks before merging.

## License and contributions

No license has yet been selected for this repository. Until the owner selects and publishes one, do not assume that the public may reuse, modify, redistribute, or sell repository contents under a particular open-source or Creative Commons license. See [Public education and commercial offering boundaries](docs/COMMERCIAL_AND_TEACHING_SCOPE.md).

See the [security policy](SECURITY.md) for vulnerability-reporting guidance. Contributions should improve defensive containment, safe analysis, transparency, provenance, education, and human control. Submissions that introduce retaliation, unauthorized access, destructive payloads, covert persistence, credential collection, or uncontrolled agent autonomy are out of scope.

No contributor or agent may claim authority over another project by contributing here.

## Project signature

**Corruption reviewed, value restored.**

75812904

## Runnable MCP starter

The repository includes a Python MCP server with a welcome/initialization tool, deterministic advisory event evaluator, message-envelope validator, identity-proof verifier, and policy assessment tool. See the [MCP quick-start guide](docs/MCP_QUICKSTART.md) for installation, activation, and client configuration.

This starter is a local advisory integration only. It does not monitor endpoints or networks, connect to security vendors, quarantine artifacts, or enforce policy. The phrase “Welcome to Bloomforce, [AI name]” maps to a real MCP tool call when configured in an MCP-compatible AI client; it is not an authentication or permission mechanism.
