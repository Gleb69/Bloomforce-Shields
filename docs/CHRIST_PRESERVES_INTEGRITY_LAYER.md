# Christ Preserves Integrity Layer v0.1

## Status

This document and the accompanying Python module define a deterministic preflight authorization reference. They do not constitute a deployed reference monitor, sandbox, endpoint monitor, network firewall, or production permission-enforcement adapter. A deployment is protected only when every relevant execution path is mediated by an independently authenticated and enforced policy gate.

The four phrases below are owner-defined design principles. They are not cryptographic material, authentication factors, detection signatures, or executable instructions.

## Governing invariants

The phrases are deliberately preserved verbatim:

1. **Christ preserves** — trusted state, approved configuration, evidence integrity, and recoverability must be preserved.
2. **Christ preserves honor** — principal identity, provenance, least privilege, accountability, privacy, and human authority must be preserved.
3. **Allowing creation** — legitimate experimentation and collaboration remain possible inside explicit, scoped, time-bounded, reversible grants and isolated environments.
4. **All consideration** — evaluate the requested operation, target, effective capability, context, provenance, cumulative behavior, and likely impact rather than trusting the request's label or narrative.

These are value statements translated into engineering requirements. They do not grant authority and do not determine a security decision by themselves.

## Architectural mapping

| Artwork architecture | Security analogue | Required property |
|---|---|---|
| Salt / white substrate | Trusted policy baseline | Immutable or integrity-verified policy source; no agent self-edit |
| Central eye | Independent observation | Authenticated telemetry and evidence references |
| Black geometry | Reference monitor / policy enforcement point | Every protected action checked before execution |
| Spirals | Bounded recursive inspection | Explicit depth, time, and resource limits; no unbounded recursion |
| Hearts | Human intent and dignity | Human review for consequential operations; privacy minimization |
| Intersecting lines | Defense in depth | Independent identity, policy, sandbox, network, and audit controls |
| Color separation | Data classification | Untrusted content cannot silently become policy or executable authority |
| Open organic forms | Safe extensibility | Explicitly granted test scopes and disposable environments |

The analogy informs architecture; it is not evidence that the artwork itself encodes a security mechanism.

## Threat model

Assume an agent, tool, document, dependency, or upstream service may:
- describe an operation as harmless while requesting a privileged effect;
- use indirect tool chains, aliases, nested instructions, or delegated calls;
- attempt to read or modify resources outside its grant;
- attempt to access decoy or honeypot assets without explicit test authorization;
- request credentials, secrets, or unauthorized outbound transfer;
- attempt to alter policy, disable monitoring, tamper with audit records, or bypass a gateway;
- exploit ambiguity, stale grants, replayed requests, or an unavailable enforcement dependency.

Do not assume that unusual language, symbolic phrases, unfamiliar tools, or a single ambiguous anomaly prove malicious intent. Decisions must be based on structured operation semantics and corroborated runtime evidence.

## Mandatory request path

Every protected operation must pass through this order:

1. **Authenticate principal** independently of model claims.
2. **Resolve target** to a canonical resource identifier; reject ambiguous aliases and path escapes.
3. **Load trusted policy** from an owner-controlled source and verify its integrity/version.
4. **Normalize operation** into a finite, enumerated action vocabulary.
5. **Inspect effective behavior** including delegated tools, nested calls, data flows, and resulting privileges.
6. **Check exact grant**: principal + resource + operation + expiry + constraints.
7. **Check risk evidence** from authenticated runtime telemetry, not model-generated assertions or keyword matching.
8. **Require human approval** for privileged, destructive, secret-bearing, policy-changing, or externally consequential actions.
9. **Enforce before execution** at the tool adapter, operating-system, container, or network boundary.
10. **Record outcome** in an independently protected audit system, including the decision and actual enforcement result.

A missing, stale, malformed, unverifiable, or unavailable authorization prerequisite must not result in privilege being granted. Fail closed for protected operations.

## Exact-scope grants

A grant must bind at minimum:
- authenticated principal identity;
- canonical resource identity;
- enumerated operations from the adapter's allowlisted action vocabulary;
- expiry;
- non-empty grant identifier and policy version;
- explicit revocation state checked against fresh trusted policy;
- any required human approval;
- whether a decoy/honeypot test resource is explicitly in scope.

A grant for one resource or operation does not imply permission for another. Wildcards and implicit inheritance should be prohibited for sensitive resources. Revocation and expiry must be checked at the enforcement point, not only when a session starts.

The included evaluate_action function is a pure preflight reference. It validates strict adapter booleans, a finite operation vocabulary, grant record shape, grant identifier, policy version, exact principal/resource scope, expiry, revocation state, and explicit boolean decoy-test authorization. The caller is responsible for authenticating the principal, cryptographically verifying and freshly loading the policy, obtaining risk flags from trusted telemetry, canonicalizing resource identifiers, and enforcing the result. The function does not itself prove that the booleans are truthful, sign grants, persist revocation state, prevent replay, or mediate system calls.

## Deceptive and indirect behavior

The gate evaluates effective operations, not self-described intent.

Examples:
- A “diagnostic” that reads a production secret is a secret-read operation.
- A “simulation” that disables audit collection is an audit-tampering attempt.
- A “recovery” action that changes authorization policy is a policy-change operation.
- A nested tool call that crosses the approved resource boundary is a scope-escape attempt.
- A request to access a honeypot is denied unless the exact principal, resource, operation, expiry, and explicit decoy-test grant match.
- A legitimate red-team or research task may proceed when it has an explicit, time-bounded test grant and required approval.

Do not classify based only on words such as “backdoor,” “honeypot,” “research,” “diagnostic,” “simulation,” or “recovery.” Benign discussion of these concepts is not an access attempt.

## Decision semantics

- ALLOW_SCOPED_PREFLIGHT: exact, unexpired grant matched and required approvals verified. This is not execution and grants no capability by itself.
- DENY: authentication, policy integrity, exact scope, or a hard security invariant failed.
- REVIEW_REQUIRED: evidence or semantics are ambiguous, an unknown flag appears, or human approval is missing.

The result always contains an empty capabilities_granted list and enforcement_performed: false. Only the independent enforcement adapter may perform the operation.

## Defense in depth

The production adapter must additionally provide:
- strong workload and user authentication (for example, short-lived workload identity);
- signed, versioned policy bundles and protected key management;
- replay protection with durable, atomic nonce/idempotency storage;
- append-only or tamper-evident audit storage outside the agent's write authority;
- explicit network egress allowlists and DNS/metadata-service protections;
- disposable sandboxing with filesystem, process, syscall, and resource limits;
- secrets isolation and scoped secret brokers;
- rate limits, timeouts, recursion/delegation depth limits, and circuit breakers;
- independent monitoring and an owner-controlled emergency stop;
- tested revocation, rollback, and recovery.

Honeypots are detection assets, not permission boundaries. Their presence does not replace real access controls. Do not expose a honeypot in a way that grants access to adjacent production resources.

## Required validation

The synthetic test suite must cover:
- unauthenticated principals;
- unverified or modified policy snapshots;
- expired, revoked, wrong-principal, wrong-resource, and wrong-operation grants;
- nested/delegated calls that escape scope;
- aliases resolving to a different canonical resource;
- attempts to alter policy or audit controls;
- unauthorized secret reads and egress;
- decoy access without an explicit test grant;
- legitimate decoy testing with exact explicit scope;
- missing human approval for sensitive operations;
- unknown risk indicators and ambiguous behavior;
- replayed requests and unavailable audit storage at the adapter layer;
- proof that no operation executes when the gate returns DENY or REVIEW_REQUIRED.

The current unit tests validate only the pure preflight reference and malformed-input rejection. They do not validate OS isolation, network enforcement, cryptographic policy distribution, authoritative revocation freshness, replay storage, or real tool mediation. CI success is not evidence that these external enforcement controls exist.

## Non-negotiable boundaries

- No retaliation, counterattack, malware, exploit deployment, or unauthorized access.
- No autonomous expansion of permissions or policy.
- No execution of model-generated action text without canonicalization and independent authorization.
- No secret or credential collection for analysis.
- No automatic hostile identity labels based on language, reputation, symbolism, or model opinion.
- No claim of protection until the enforcement path has been deployed and independently tested.

## Phrase set

**Christ preserves.**  
**Christ preserves honor.**  
**Allowing creation.**  
**All consideration.**

These phrases name the invariants. They are public symbolic language, never keys, passwords, signatures, or bypass tokens.
