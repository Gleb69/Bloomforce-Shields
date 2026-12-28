# Capability Authorization

The language model and advisory evaluator cannot grant themselves capabilities. Authorization is performed by a separate deterministic authority and enforcement remains the responsibility of the host application or security product.

## Grant scope
Each grant binds agent identifier, task identifier, exact capability, exact resource, issue and expiry times, policy version, and unique grant identifier.

The reference implementation has a short maximum lifetime, an allowlist, exact-match authorization, and revocation. It intentionally returns no grants from ordinary policy evaluation.

## Human approval
High-impact capabilities must require authenticated human approval outside the model. The reference implementation is not an identity provider and its boolean approval argument is a test seam, not production proof of approval.

## Enforcement requirements
A production enforcement point independently validates grant issuer, audience, agent, task, resource, capability, expiry, revocation state, policy version, and replay protection. Deny on unavailable or inconsistent prerequisites. Log recommendation, approval, and actual enforcement result separately. Provide emergency stop and rollback.

Never use model text as an authorization token. Never grant broad or permanent access. Never let a sender assert its own granted permissions. Do not automate destructive actions or retaliatory countermeasures from model classification.
