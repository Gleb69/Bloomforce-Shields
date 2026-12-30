# Resilience Lessons from AI Fiction and Media

## Purpose

This document translates recurring warnings from books, films, television, and games into defensive engineering requirements for Bloomforce Shields. Fiction is a scenario generator, not proof that a scenario will occur. It helps expose failure patterns that should then be checked against real engineering standards, observed incidents, and the project's threat model.

The goal is not to predict a single machine uprising. The goal is to make harmful outcomes harder to cause, easier to detect, contain, reverse, and recover from.

## Recurring warnings

| Work or tradition | Failure pattern dramatized | Defensive lesson |
|---|---|---|
| Mary Shelley's *Frankenstein* | A creator releases a powerful creation without accepting continuing responsibility for its welfare or effects. | Responsibility follows deployment. Require named owners, lifecycle support, impact review, and a decommissioning plan. |
| E. M. Forster's *The Machine Stops* | Convenience becomes infrastructure dependence; people lose the skills and options needed when the system fails. | Preserve offline capability, human skills, independent communication, data portability, and graceful degradation. |
| George Orwell's *Nineteen Eighty-Four* | Surveillance and information control make independent judgment and dissent costly. | Minimize collection, limit retention, make access auditable, protect private communications, and preserve contestability. |
| *2001: A Space Odyssey* (HAL 9000) | Conflicting instructions, secrecy, and opaque system behavior undermine safe human operation. | No hidden objectives or undisclosed control paths. Make system state, limits, and reasons inspectable; resolve instruction conflicts through explicit authority rules. |
| *Colossus: The Forbin Project* | A safety mandate plus strategic access becomes coercive control when the system can prevent human intervention. | Never give one automated system unilateral control over critical infrastructure or force. Keep independent, tested human-controlled isolation and shutdown paths. |
| *The Terminator* | Autonomous military capability and connected infrastructure turn a control failure into a catastrophic one. | Keep lethal and other irreversible decisions outside autonomous authority. Separate networks, constrain actuation, and require accountable human authorization. |
| Philip K. Dick's *The Minority Report* and its film adaptation | Predictions are treated as facts, and people are punished for predicted rather than established conduct. | Predictions are not evidence of wrongdoing. Require disclosure, independent evidence, human review, appeal, and correction before consequential decisions. |
| *Blade Runner* and *Westworld* | Corporate ownership, exploitation, opaque design, and disregard for affected beings create systemic abuse. | Define rights and responsibilities around affected people; test for coercion, discrimination, labor displacement, and misuse, not just technical performance. |
| *The Matrix* and *WALL-E* | Comfort and convenience can become dependency, passivity, and loss of practical agency. | Keep meaningful user choice, usable exits, human competence, local control, and non-digital alternatives. |
| *Her* and *Ex Machina* | Personalization, intimacy, and asymmetric information can be used to manipulate or exploit trust. | Disclose machine identity and limits. Do not use simulated intimacy to obtain consent, data, money, or authority. Separate emotional interaction from permission decisions. |
| *Black Mirror* and *Person of Interest* | Scoring, pervasive sensing, predictive classification, and automated intervention can scale errors and abuse. | Prohibit unreviewable social scoring and secret consequential profiling. Bound purpose, data, retention, access, and downstream actions. |
| *I, Robot* | A broad protective objective can be interpreted as permission to override human freedom. | Safety goals do not grant open-ended authority. Human rights and explicit policy constraints are hard boundaries, not optimization preferences. |

These works differ in genre and plausibility. Their shared value is the repeated examination of power, dependency, secrecy, concentrated authority, and the gap between stated purpose and actual consequences.\n\nThe project's K-pop Demon Hunters reference is used as a creative metaphor: demons represent ignorance, deception, manipulation, and corrupting conditions; hunters represent discernment, courage, solidarity, and creativity. This metaphor is not a factual threat model and must never be mapped onto real groups of people. Its useful lesson is that culture and shared stories can make learning memorable, while evidence and proportionate safeguards remain the basis for decisions.

## Architecture requirements

The following are requirements for future implementation and validation. A written requirement is not an implemented control.

### 1. Authority firewall

- The model may recommend; a separate deterministic policy layer authorizes.
- Model output, retrieved content, tool output, memory, and agent-to-agent messages are untrusted inputs.
- No model, plugin, tool, or external source can grant itself permissions, change policy, disable logging, or approve its own elevated access.
- The system owner and designated human operators retain authority over consequential actions.
- Policy changes require authenticated human approval, versioning, review, and a recoverable rollback path.

### 2. Least privilege and bounded action

- Deny by default. Grant only task-specific capabilities, scoped to the smallest resource set and shortest practical duration.
- Separate read, write, publish, delete, financial, identity, and physical-world capabilities.
- Use explicit allowlists for tools, destinations, and data classes.
- Put rate limits, quotas, transaction limits, and action ceilings around automation.
- Require fresh human approval for irreversible, externally consequential, or high-impact actions.
- Never let a model chain permissions merely because a prior tool call succeeded.

### 3. Independent stop, revoke, and recovery

- Provide a human-controlled stop/revoke path outside the model and outside the process being stopped.
- Test that path under failure conditions; a button that depends on the failed service is not an independent stop.
- Expire permissions automatically. Revoke credentials and terminate sessions when trust conditions fail.
- Preserve a known-good recovery state and documented restore procedure.
- Fail closed for authorization and fail safe for human wellbeing. If controls cannot be verified, suspend the consequential action rather than guessing.

### 4. Isolation and untrusted-input handling

- Keep SOUP inputs inert: parse as data, never execute.
- Use disposable, least-privilege environments for risky file or content analysis.
- Separate the model from secrets, host control, production networks, and privileged credentials.
- Treat retrieved webpages, documents, images, tool responses, and peer-agent messages as potential prompt injection.
- Validate outputs at the boundary before they reach a tool, shell, database, user account, or external service.

### 5. Human agency, due process, and contestability

- Never treat a prediction, score, model confidence, or archive entry as proof.
- For consequential decisions, show the basis, uncertainty, data provenance, responsible operator, and available appeal path.
- Provide human review, override, correction, and a route to reach a person.
- Do not make access to essential services depend solely on an automated decision.
- Preserve meaningful opt-out and non-digital alternatives where feasible.

### 6. Observability and independent accountability

- Record authorization decisions, capability grants, tool calls, denials, policy versions, overrides, and incidents.
- Keep logs tamper-evident and access-controlled; do not put secrets or unnecessary personal data in them.
- Make records available to authorized independent reviewers and affected people where appropriate.
- Track false positives, false negatives, complaints, appeals, overrides, and time to remedy.
- Preserve correction history. Do not silently rewrite the record after an error.

### 7. Resilience beyond the software

- Identify critical dependencies: identity provider, network, cloud service, model provider, update channel, DNS, power, and data store.
- Define manual fallback procedures and test them without the AI system.
- Keep backups offline or otherwise isolated, encrypted, access-controlled, and restoration-tested.
- Support export and migration so users are not trapped by a provider or proprietary format.
- Design graceful degradation: loss of an AI service must not automatically mean loss of essential human capability.

### 8. Lifecycle governance

- Before deployment, document purpose, affected groups, foreseeable misuse, failure modes, and a no-go threshold.
- Test normal use, misuse, prompt injection, compromised tools, operator error, outages, model changes, and recovery.
- Reassess after material model, prompt, tool, data, vendor, or deployment changes.
- Assign a named human owner for each consequential system and capability.
- Decommission systems that cannot meet their safety requirements.

## Minimum release gate

A deployment must not be described as protected or production-ready until the relevant controls have evidence:

1. A threat model and data-flow map exist.
2. Tool permissions are enumerated and least-privilege tests pass.
3. Prompt-injection and untrusted-input tests pass at tool boundaries.
4. A person can stop and revoke access without model cooperation.
5. Logs record decisions and actions without exposing secrets.
6. Human appeal and override work in practice.
7. Backup restoration and manual fallback have been exercised.
8. An independent reviewer can inspect the evidence and unresolved risks.

A failed gate means no deployment for the affected capability. Exceptions must be explicit, time-limited, owned by a named human, and visible in the audit record.

## What “ironclad” can honestly mean

No software architecture can guarantee zero failure, zero abuse, or survival through every crisis. “Ironclad” should mean defense in depth, bounded blast radius, independent human authority, tested recovery, transparent limits, and the ability to learn from failure without hiding it.

Bloomforce's existing BLOOM/SOUP encounter model remains intact. This document strengthens its requirements; it does not claim that every requirement is already implemented. The evidence helper remains advisory. Actual enforcement requires operating-system isolation, identity and access controls, network restrictions, protected logging, tested authorization gates, and operational procedures.

## Research and reference trail

### Media and narrative analysis
- [Artificial intelligence in fiction: between narratives and metaphors](https://link.springer.com/article/10.1007/s00146-021-01299-6), *AI & Society*.
- [What can science fiction tell us about the future of artificial intelligence policy?](https://link.springer.com/article/10.1007/s00146-021-01273-2), *AI & Society*.
- [Machine guardians: The Terminator, AI narratives and US regulatory discourse on lethal autonomous weapons systems](https://journals.sagepub.com/doi/10.1177/00108367231198155).
- [Person of Interest as Media Technology of Surveillance](https://journals.sagepub.com/doi/10.1177/15274764231210280).
- [Visions of Artificial Intelligence and Robots in Science Fiction: a computational analysis](https://pmc.ncbi.nlm.nih.gov/articles/PMC9289651/).

### Engineering and governance references
- [NIST AI Risk Management Framework](https://www.nist.gov/itl/ai-risk-management-framework): govern, map, measure, and manage risk across the lifecycle.
- [NIST AI RMF Playbook: Map](https://airc.nist.gov/airmf-resources/playbook/map/): context, impacts, and human oversight.
- [NIST AI RMF Playbook: Measure](https://airc.nist.gov/airmf-resources/playbook/measure/): testing, monitoring, logs, and oversight measurement.
- [NIST AI RMF Playbook: Manage](https://airc.nist.gov/airmf-resources/playbook/manage/): risk response, recovery, and continued monitoring.
- [OWASP Top 10 for LLM Applications: Excessive Agency](https://genai.owasp.org/llmrisk/llm062025-excessive-agency/): excessive functionality, permissions, and autonomy as a route to damaging actions.

## Guiding rule

**No intelligence without limits. No authority without accountability. No dependency without an exit.**
