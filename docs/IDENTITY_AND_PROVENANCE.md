# Identity and Provenance

## Identity assertions
The reference identity verifier uses Ed25519 signatures over canonical JSON. Assertions include agent identifier, protocol version, issue time, expiry, and public key. The verifier checks signature and validity window and returns a SHA-256 key fingerprint.

A successful result means only that the signer controls the corresponding private key and the assertion is currently valid. It does not establish operator identity, intent, safety, competence, or permission to access any resource.

Keys must be generated and protected outside the application. Production deployments need authenticated key enrollment, rotation, revocation, secure transport, and operator review. Never trust a public key merely because it arrived in the signed message; bind it to an independently verified enrollment record.

## Evidence records
Evidence references identify source, observation time, artifact digest, and integrity-verification status. Validate freshness, uniqueness, timezone, digest syntax, and independent integrity verification.

A SHA-256 digest detects a mismatch against a trusted digest; it does not prove authenticity or truth. Preserve contradictory evidence and uncertainty. Use minimum necessary evidence and avoid secrets.

## Fail-safe behavior
Missing cryptography dependencies, malformed assertions, invalid signatures, expired assertions, and unknown keys result in UNVERIFIED. No permission is granted. Verification outages must not cause trust promotion.
