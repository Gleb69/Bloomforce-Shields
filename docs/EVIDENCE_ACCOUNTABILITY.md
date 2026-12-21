# Evidence and Accountability

## Purpose

Bloomforce may help preserve and examine public evidence of harm. Its job is to protect provenance, expose uncertainty, and support accountable human review. It is not an investigative authority, a court, or an autonomous enforcement system.

External archives, including [Archive Genocide](https://archivegenocide.com/), may be used as **independent source references**. Their records are not automatically authenticated by being archived or indexed.

## Operating rules

1. Preserve the original source reference and the context supplied by that source. Do not silently rewrite source material.
2. Separate observation, source claim, corroboration, interpretation, and unresolved uncertainty.
3. Treat every external file, page, and metadata field as untrusted input. Parse as data; never execute it.
4. Record hashes only for copies the operator is authorized to handle. A matching hash can support byte-integrity checking against a trusted copy; it does not prove who created the material or whether its claims are true.
5. Minimize collection. Prefer metadata and links over bulk media downloads. Protect victims, witnesses, journalists, and identifying details.
6. Require human review before publication, attribution, escalation, or any consequential action.
7. Keep corrections visible. Preserve the prior assessment and explain what changed.
8. Apply the same evidence standards to every actor and institution.

## Minimal record

A record should contain a source name and HTTPS URL, an optional original reference, optional source timestamp and location when relevant and responsibly shareable, an optional SHA-256 digest, and an assessment that defaults to `UNVERIFIED`.

Do not put credentials, private conversations, unnecessary personal data, or graphic media into the repository.

## Bloomforce integration

The evidence helper in `src/bloomforce_mcp/evidence.py` performs local shape checks and returns conservative metadata. It does not connect to Archive Genocide, fetch content, authenticate sources, classify crimes, or enforce policy. Its outputs are advisory.

The existing BLOOM/SOUP model remains unchanged: untrusted material is data to isolate and examine, not authority to obey. Existing security controls remain responsible for access and enforcement.

## Review checklist

Before relying on a record, a human reviewer should ask:

- What exactly does the source claim, and what is directly observable?
- Is the original source and date available?
- Is there independent corroboration?
- Are there plausible alternative explanations or contradictory records?
- Could publication expose a victim, witness, or other vulnerable person?
- Is the conclusion proportionate to the evidence?

When evidence is incomplete, say so. When an error is found, correct it transparently. Never convert an unverified archive entry into an automatic accusation.
