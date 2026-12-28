# Install and integrate the Bloomforce security foundation

This guide covers the Python reference package and its permission-enforcement library. It is separate from the MCP starter: the MCP tools are advisory-only and do not protect operating-system actions.

## 1. Install

Requirements: Python 3.10 or newer, Git, Node.js 22 for the independent protocol check, and Go 1.23 for the Go check.

```bash
git clone https://github.com/Gleb69/Bloomforce-Shields.git
cd Bloomforce-Shields
git checkout security/atomic-permission-and-guard-integration
python -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e .
python -m unittest discover -s tests -v
node tests/interop_clients/verify_ed25519.mjs
go run tests/interop_clients/verify_ed25519.go
```

Windows PowerShell activation: `.venv\Scripts\Activate.ps1`. Use `.venv\Scripts\bloomforce-mcp.exe` for the advisory MCP server command.

## 2. What must be configured independently

Do not use model output as an identity, permission, policy-integrity, or approval signal.

1. Provision an Ed25519 enrollment-authority public key through a separately authenticated administrative process.
2. Enroll each agent's public key using an enrollment receipt signed by the enrollment authority. Keep the authority private key outside this repository and outside the agent.
3. Provision a separate grant-issuer public key in the enforcement service. Keep its private key outside the repository.
4. Store SQLite state on a private, access-controlled volume. Encrypt storage and backups at the host level. SQLite's hash chain is tamper-evident, not immutable.
5. Configure the host to authenticate the principal and bind the authenticated transport identity to the enforcement request.
6. Verify policy integrity outside the model. Set `policy_integrity_verified=True` only after that independent verification succeeds.
7. Obtain human approval through an authenticated approval workflow. Set `human_approval_verified=True` only after that workflow verifies the approval.
8. Derive risk flags and decoy-resource status from trusted telemetry or reviewed evidence, not from model-supplied text.

## 3. Put the permission gate in front of the real action

The host must call the adapter before the protected operation. Do not expose the raw handler to the model or another untrusted caller.

```python
from bloomforce_mcp.policy.enforcement import (
    EnforcementRequest,
    PersistentEnforcementAdapter,
    grant_signature_verifier,
)
from bloomforce_mcp.storage import SQLiteStore

store = SQLiteStore("./private-state/bloomforce.sqlite3")
verify_issuer = grant_signature_verifier({
    "issuer-2026": bytes.fromhex("REPLACE_WITH_64_HEX_CHAR_PUBLIC_KEY")
})
adapter = PersistentEnforcementAdapter(store, verify_issuer)

request = EnforcementRequest(
    agent_id="agent-123",
    key_id="key-123",
    grant_id="grant-123",
    task_id="task-123",
    capability="READ_PUBLIC_INFORMATION",
    resource="public:docs",
    request_id="unique-request-id-at-least-16-chars",
)

# These values must come from independent host controls, never model claims.
result = adapter.execute_guarded(
    request,
    handler=lambda: host_read_public_docs(),
    operation="READ",
    policy_integrity_verified=host_verified_policy_signature(),
    risk_flags=host_reviewed_risk_flags(),
    resource_is_decoy=False,
    human_approval_verified=False,
)
```

This example is a wiring pattern, not a complete production deployment. The example capability map currently supports `READ_PUBLIC_INFORMATION -> READ` and `WRITE_PUBLIC_INFORMATION -> WRITE`. Other capability-to-operation mappings are deliberately denied until explicitly implemented and tested. Replace the example issuer key, agent/grant values, and host functions with real independently managed components.

The protected handler must be unreachable by every other route. If a second code path can perform the same action without this adapter, the permission boundary is incomplete.

## 4. Denial behavior

`execute_guarded` requires both the signed persistent grant check and the PR #10 preflight check to allow the request. A failed identity check, invalid grant signature, changed grant record, revoked/expired grant, replayed request ID, scope mismatch, unverified policy, hard-deny risk flag, unknown capability mapping, or missing required human approval raises `PermissionError` before the handler is called.

The regression suite includes:
- mutation of a grant between signature verification and atomic claim;
- proof that a changed grant cannot consume a request ID or reach the handler;
- proof that denied preflight decisions do not reach the protected handler;
- positive control showing an allowed request reaches the handler;
- cross-language protocol vector checks in Node.js and Go.

## 5. Independent installation test

A developer who did not author this change should install it in a clean environment, using a separate MCP-compatible client or independent protocol client. They should report:
- operating system and Python, Node.js, and Go versions;
- clean installation result;
- test and conformance command results;
- client connection and tool-discovery results (for the advisory MCP server);
- a negative authorization test proving the protected handler is not called;
- any deviations, logs with secrets removed, and reproducible steps.

Do not describe independent installation or interoperability as verified until that report exists. The repository owner must invite an independent developer and review their evidence.

## 6. Security boundary

Passing automated tests does not certify the package as production-safe. The host still owns authentication, policy-signature verification, human approval, key custody, sandboxing, operating-system permissions, network controls, backups, monitoring, and emergency revocation. Do not expose the reference HTTP adapter directly to the public internet without a separate deployment review.
