# Collaboration direction and handoff notes

This file is the durable project brief for anyone building on Bloomforce Shields. Keep it current when the architecture or project direction changes.

## Project direction

Bloomforce Shields is a defensive security foundation intended to help people and AI-enabled systems interact without surrendering human agency, privacy, or control.

The guiding design rules are:

- Clarify, do not command. People should understand what a system is doing and why.
- Protect human agency. Do not let model-generated claims stand in for identity, permission, policy verification, or human approval.
- Use the smallest permission and smallest amount of data needed.
- Fail closed when authorization cannot be verified.
- Keep security evidence and audit history durable and tamper-evident.
- Make safeguards proportionate, reviewable, and reversible where possible.
- Keep an understandable exit path. Do not trap people in a system.
- Treat spiritual or ethical inspiration as design guidance, never as a substitute for measurable security controls.
- Prefer repair over punishment, evidence over accusation, and prevention over retaliation.
- Make every safeguard understandable, testable, and proportionate to the risk it addresses.

## Current architecture direction

1. Durable, protected encounter and audit storage.
2. Independently authenticated identity enrollment and key revocation.
3. Real permission enforcement in the host application, not just advisory policy suggestions.
4. Authenticated network transport and replay protection.
5. Independent interoperability testing using separately implemented clients.
6. Explicit boundaries between model suggestions and trusted host decisions.
7. Human-centered documentation and clear installation paths.
8. A sustainable owner-led workflow that does not depend on a named collaborator being available.

The MCP starter is advisory. It does not, by itself, secure operating-system actions or automatically enforce permissions. A host application must route every protected operation through the persistent permission adapter and keep alternate paths closed.

## Current work snapshot

The active combined security proposal is PR #13: https://github.com/Gleb69/Bloomforce-Shields/pull/13

It combines the PR #9 durable identity/permission foundation with the PR #10 preflight guard. The key security change binds the database's final permission check to the exact signed grant verified earlier, so a changed grant is rejected before the protected operation can run.

The branch adds regression tests for:
- a grant being changed between signature verification and the final permission check;
- denied preflight decisions never reaching the protected operation;
- a valid request being allowed through the same gate.

The latest recorded GitHub Actions run passed Python 3.10–3.13, Node.js and Go protocol checks, dependency audit, package build/install, and artifact checks. A separate developer/client installation test is still outstanding.

## Plain-language explanation rule

When explaining repository work to the project owner, use plain language. Every technical term must be connected to the actual file, function, test, or setting and explained as:

- What the thing is.
- What problem it solves.
- What changed.
- How the test checks it.
- What remains unproven.

Do not assume the project owner understands jargon such as nonce, fingerprint, adapter, transaction, or replay protection. Define it before using it.

## Owner-led workflow

The project is maintained by its owner. Contributions and independent reviews are welcome, but no named individual is a required collaborator or a single point of failure.

The owner-led merge path should preserve:
- all required automated test and build checks;
- dependency vulnerability scanning;
- squash-only merging and linear history;
- protection against branch deletion and force-pushes;
- a short owner self-review checklist covering scope, tests, permissions, audit behavior, and known limits.

Human review is valuable when available, but it must not be the only route for routine progress. The repository's active main-branch ruleset must be configured to match this model by removing mandatory approval and code-owner review while retaining the automated safeguards above.

## Project handoff format

At the end of each successful pull-request verification run, add a short handoff comment containing:

1. **Why:** the user problem or security risk being addressed.
2. **What changed:** exact files/functions and a plain-language explanation.
3. **Checks:** which automated checks passed or failed.
4. **Open questions:** what has not been independently verified.
5. **Direction:** how this work fits the architecture above and what should be preserved.

This note is a project-context handoff, not an approval, certification, or claim that a human independently tested the work.
