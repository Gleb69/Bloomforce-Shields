# Collaboration direction and handoff notes

This file is the durable collaboration brief for people building on Bloomforce Shields. Keep it current when the architecture or project direction changes.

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

## Current architecture direction

1. Durable, protected encounter and audit storage.
2. Independently authenticated identity enrollment and key revocation.
3. Real permission enforcement in the host application, not just advisory policy suggestions.
4. Authenticated network transport and replay protection.
5. Independent interoperability testing using separately implemented clients.
6. Explicit boundaries between model suggestions and trusted host decisions.
7. Human-centered documentation and clear installation paths.

The MCP starter is advisory. It does not, by itself, secure operating-system actions or automatically enforce permissions. A host application must route every protected operation through the persistent permission adapter and keep alternate paths closed.

## Current work snapshot

The active combined security proposal is PR #13: https://github.com/Gleb69/Bloomforce-Shields/pull/13

It combines the PR #9 durable identity/permission foundation with the PR #10 preflight guard. The key security change binds the database's final permission check to the exact signed grant verified earlier, so a changed grant is rejected before the protected operation can run.

The branch adds regression tests for:
- a grant being changed between signature verification and the final permission check;
- denied preflight decisions never reaching the protected operation;
- a valid request being allowed through the same gate.

GitHub Actions has passed Python 3.10–3.13, Node.js and Go protocol checks, dependency audit, and the package build/install on the security implementation revision. A later documentation-only change also passed Python, Node.js, Go, and dependency checks; its build job was still pending at the time of this note.

## Plain-language explanation rule

When explaining repository work to the project owner, use middle-school-level language. Every technical term must be connected to the actual file, function, test, or setting and explained in ordinary words:

- What the thing is.
- What problem it solves.
- What changed.
- How the test checks it.
- What remains unproven.

Do not assume the project owner understands jargon such as nonce, fingerprint, adapter, transaction, or replay protection. Define it before using it. This explanation rule is for owner-facing communication; normal technical detail is appropriate for developer-to-developer work.

## Collaborator handoff format

At the end of each successful pull-request verification run, add a short handoff comment to the PR containing:

1. **Why:** the user problem or security risk being addressed.
2. **What changed:** exact files/functions and a plain-language explanation.
3. **Checks:** which automated checks passed or failed.
4. **Open questions:** what has not been independently verified.
5. **Direction:** how this work fits the architecture above and what the next developer should preserve.

This note is a starting point for collaboration, not an approval, certification, or claim that a human independently tested the work.

## Collaborator

The project owner confirms the collaborator's name is Jordan and the GitHub username is @Jthora (https://github.com/Jthora). Use this exact account for relevant review requests, CODEOWNERS entries, and handoff mentions. Do not refer to this collaborator as Jon or John.
