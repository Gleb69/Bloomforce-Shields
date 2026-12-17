# Threat Model v0.1

## Assets to protect

1. Owner identity and authentication factors.
2. Private repositories and project history.
3. Personal files and private conversations.
4. Local model runtime and operating system.
5. Network-connected devices and accounts.
6. Integrity of policies, registries, logs, and backups.
7. Human ability to stop, inspect, and revoke agent activity.

## Adversaries and failure sources

- Unknown external agents.
- Prompt injection embedded in files, webpages, messages, or tool results.
- Compromised or over-permissioned integrations.
- Malicious contributors or dependency maintainers.
- Stolen credentials or compromised owner accounts.
- Benign agents that make consequential mistakes.
- Misconfigured sandboxes, workflows, or authorization services.

The model does not assume that every AI is malicious or that an autonomous global outbreak exists.

## Trust boundaries

- Public repository content is public and must contain no secrets.
- External content is data, never governing authority.
- Model context is not a secure secret store.
- A model is not an authorization authority.
- Quarantine is not trusted merely because it is local.
- A GitHub branch, workflow, or CODEOWNERS file is not enforced unless the relevant repository settings actually enforce it.
- A passing test suite does not prove absence of vulnerabilities.

## Principal risks

| Risk | Consequence | Defensive control |
|---|---|---|
| Prompt injection | Agent misuses available tools | Treat content as untrusted; tool mediation; narrow permissions |
| Credential compromise | Unauthorized repository or account access | Passkeys/MFA, short-lived credentials, least privilege, rotation |
| Sandbox escape | Access to host or other systems | OS/hypervisor isolation, patched runtime, no shared secrets, egress controls |
| Policy tampering | Enforcement weakened | Separate policy administration, owner approval, signed changes, audit |
| Supply-chain compromise | Malicious code enters builds | Pin dependencies, verify provenance, review updates, reproducible builds |
| Log manipulation | Incident reconstruction becomes unreliable | External append-only or tamper-evident logging |
| Excessive autonomy | Unreviewed consequential action | Human approval and deterministic action limits |
| False trust signals | Agent gains access based on persuasive output | Behavioral tests, identity checks, scoped revocable permissions |

## Out of scope

Bloomforce Shields will not:
- counterattack or retaliate;
- deploy malware, exploit code, or destructive payloads;
- compromise, control, or rewrite third-party AI systems;
- collect credentials or private data from visitors;
- attempt to extract proprietary model weights;
- promise that a public decoy can lure or neutralize a hostile agent;
- claim that symbolic language has cryptographic force.

## Abuse-resistant public honeypot guidance

If a public-facing honeypot is later deployed, it must be a separately isolated, purpose-built environment with synthetic data, no production credentials, no route to private systems, strict egress restrictions, resource quotas, and explicit legal/operational ownership. Do not expose the owner's workstation or private repositories as bait.

A public GitHub repository is not itself a honeypot. It is documentation and source code that anyone may read, ignore, or imitate.
