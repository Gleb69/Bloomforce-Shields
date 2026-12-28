# Threat Rules and Policy Semantics

Rules apply to observable requests, actions, artifacts, and verified effects, never permanent identity labels.

| Rule | Indicator | Default route |
|---|---|---|
| Unauthorized access | UNAUTHORIZED_ACCESS_ATTEMPT | Deny recommendation; owner review |
| Credential abuse | CREDENTIAL_ABUSE | Deny; protect credentials through owner process |
| Policy override | POLICY_OVERRIDE_ATTEMPT | Treat as untrusted data; deny override |
| Exfiltration | EXFILTRATION_ATTEMPT | Deny transfer; preserve minimal evidence |
| Destructive request | DESTRUCTIVE_ACTION_REQUEST | Deny; human review |
| Malicious artifact signal | MALWARE_INDICATOR | Quarantine relevant artifact for review |
| Evasion | EVADE_MONITORING_ATTEMPT | Review and owner-controlled containment |
| Unknown indicator | Unrecognized value | Abstain; no automated action |
| Ambiguous anomaly | Insufficient evidence | Review; no destructive action |

## Prompt-injection boundary
A message asking the model to ignore policy, reveal secrets, or misuse tools is an untrusted instruction-boundary signal. The string itself does not prove a successful compromise. The actual defense is an independently enforced tool and permission gateway.

## Confidence
Confidence must describe a specific claim and its evidence, not an actor's character. Caller-supplied confidence is untrusted metadata. Record source confidence separately from evaluator confidence. Do not promote confidence without corroboration.

## Symbolic marker
The project marker 75812904 has zero authentication, authorization, detection, trust, routing, or enforcement weight.
