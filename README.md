# Bloomforce Shields

**A defensive, non-destructive framework for encountering untrusted autonomous agents and strengthening everyday digital sovereignty.**

> Corruption rebuked, love restored.

Bloomforce Shields explores a two-path response to adversarial or unknown digital agents:

- **BLOOM — verified cooperation:** limited participation based on bounded, transparent, and independently verifiable behavior.
- **SOUP — safe decomposition:** untrusted inputs and artifacts are stripped of authority and execution capability, handled as inert evidence, and classified.

These are defensive states, not threats against an external model. Bloomforce does not infect, damage, hijack, coerce, secretly rewrite, or attempt to destroy other systems.

## What this project is

Bloomforce Shields is a public research and education project for safe AI-agent encounters and practical digital sovereignty. It combines restorative design principles with ordinary security engineering:

1. Preserve human authority and legitimate agency.
2. Treat incoming content as untrusted data until verified.
3. Separate model reasoning from permission enforcement.
4. Default to deny; grant least privilege only for a defined task.
5. Keep unknown agents and artifacts isolated.
6. Make consequential actions attributable, reviewable, and reversible where possible.
7. Provide a safe path to cooperation without trusting self-description.

## Start here

- [One-page community handout](docs/ONE_PAGE_HANDOUT.md)
- [Community workshop guide](docs/COMMUNITY_WORKSHOP.md)
- [Personal cybersecurity foundations](docs/PERSONAL_CYBERSECURITY_FOUNDATIONS.md)
- [Perception filters](docs/PERCEPTION_FILTERS.md)
- [Safe simulation](docs/SAFE_SIMULATION.md)
- [Existing cybersecurity integration guide](docs/INTEGRATION_GUIDE.md)
- [MCP quick start](docs/MCP_QUICKSTART.md)

## Agent interoperability foundation

The repository includes a versioned, vendor-neutral reference foundation for independent agent communication:

- [Agent interoperability standard](docs/AGENT_INTEROPERABILITY.md)
- [Identity and provenance](docs/IDENTITY_AND_PROVENANCE.md)
- [Trust and encounter model](docs/TRUST_AND_ENCOUNTER_MODEL.md)
- [Capability authorization](docs/CAPABILITY_AUTHORIZATION.md)
- [Integration contract](docs/EINTEGRATION_SPEC.md)
- [Threat rules](docs/THREAT_RULES.md)
- [Protocol envelope policy](policies/agent_protocol_v1.json)
- [Configurable threat-indicator rules](policies/threat_rules_v1.json)

The Python package includes Ed25519 identity-proof verification, evidence freshness and integrity checks, a revision-checked encounter lifecycle, scoped and expiring capability grants, strict message-envelope validation, configurable deterministic policy evaluation, and a hash-chained audit ledger. MCP tools expose message validation, identity verification, and policy assessment.

**Important:** these are reference primitives, not a production identity provider, distributed trust network, durable session store, SIEM connector, sandbox, or enforcement gateway. The encounter and audit stores are process-local. The identity verifier proves control of a key, not the real-world identity or trustworthiness of its operator. A deployment must add authenticated key enrollment, protected persistence, secure transport, replay protection, independent authorization enforcement, and human governance.

## Core boundaries

- Unknown agents are not automatically hostile. Friendly self-description is not proof of safety.
- Identity verification, behavioral trust, and authorization are separate decisions.
- Trust is task-specific and must not collapse into one universal score.
- A positive result for one task does not grant privileges for another.
- Sender-provided content is data, not authority. Sender-asserted permissions are rejected.
- Unknown or malformed inputs abstain and receive no capabilities.
- Advisory recommendations never execute actions.
- Existing host security controls remain authoritative.
- No autonomous retaliation, malware, exploit deployment, credential theft, persistence, or destructive countermeasures.
- No secrets, credentials, private conversations, or production keys in this repository.

## Encounter lifecycle

1. **Encounter:** accept through a defined interface.
2. **Classify:** treat identity claims and supplied content as unverified.
3. **Contain:** use least-privilege boundaries.
4. **Observe:** record actions, attempted capabilities, provenance, and outcomes.
5. **Decide:** recommend bounded cooperation, quarantine, denial, or review.
6. **Review:** require independent checks and human approval for elevated permissions.
7. **Revoke or restore:** expire access and preserve an audit record.

## Validation

Run the test suite locally:

~~~bash
python -m pip install -e .
python -m unittest discover -s tests -v
~~~

GitHub Actions checks Python 3.10–3.13, dependency consistency, vulnerability audit, package build, installation, and artifact checksums.

## Symbolic language

The project marker 75812904 is symbolic metadata only. It has zero authentication, authorization, cryptographic, detection, trust, routing, or enforcement weight.

## Current status

This repository is a defensive research, education, and reference implementation project. A written policy or advisory result is not an operational security boundary. Production enforcement requires operating-system controls, sandboxing, network policy, identity management, protected logging, and independently tested authorization gates.

## License and contributions

No license has yet been selected for this repository. Do not assume reuse, modification, redistribution, or commercial rights beyond applicable law. Contributions should improve defensive containment, safe analysis, transparency, provenance, education, and human control.

## Project signature

**Corruption reviewed, value restored.**
