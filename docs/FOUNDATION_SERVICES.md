# Durable Foundation Services

Status: implementation foundation, version 1.0 draft. This document separates implemented reference components from deployment guarantees.

## 1. Durable encounter and audit storage

SQLiteStore persists encounter records, enrolled keys, grants, consumed request nonces, and audit events. It enables foreign-key checks, WAL journaling, FULL synchronous commits, restrictive database/WAL file permissions, revision compare-and-swap for encounter transitions, and append-only audit triggers. Audit records form a SHA-256 hash chain and can be verified after restart.

This is tamper-evident, not immutable. A privileged host operator can replace the database, remove triggers, or rewrite the chain. Production deployments should export signed checkpoints to an independently administered append-only service or WORM storage, encrypt the storage volume and backups, monitor backup/restore, and define retention and deletion. SQLite file permissions are not encryption. Local SQLite is a single-host persistence adapter, not a distributed consensus database.

## 2. Independently authenticated identity enrollment and revocation

IdentityRegistry accepts enrollment only when an enrollment authority, configured out of band as a trust root, signs the canonical enrollment receipt. The enrolled key is bound to an agent ID and key ID in durable storage. Verification requires a matching active enrollment and a valid Ed25519 proof. Revocation is persistent and audited. Rotation means enrolling a new key ID and revoking the old key; never silently replace a key under the same identifier. Enrollment validity is capped at one year.

The trust root must be provisioned through a separately authenticated administrative process. This package does not provide an identity proofing service for real-world people or organizations. Key possession is not proof of legal identity, safety, competence, or trustworthiness. Revocation is authoritative only for services consulting the same current registry; multi-region deployments need authenticated revocation distribution and defined cache lifetimes.

## 3. Independent permission enforcement adapter

PersistentEnforcementAdapter checks active enrolled identity, a signed grant verified by a separately configured issuer public key, grant expiry, revocation, and exact agent/task/capability/resource scope. Grant signatures use Ed25519 over a canonical, versioned set of grant fields. Its execute method calls only a handler explicitly injected by the host, consumes a one-time request ID, and records authorization and execution outcome.

The host remains responsible for defining handlers, authenticating human approvals, protecting grant-issuer keys, and ensuring the adapter sits in the actual execution path. A library that is not placed in front of every protected action is not an enforcement boundary. Never pass arbitrary model-generated callables or shell commands as handlers. The host must also bind the authenticated transport principal to the enforcement request; do not trust caller-supplied agent IDs alone.

## 4. Authenticated network transport and replay protection

BloomforceHTTPServer accepts POST /v1/messages over mutual TLS only. The TLS context must require client certificates and trust a deliberately configured client CA. Requests also carry an Ed25519 signature bound to method, path, timestamp, nonce, and body digest. The signer must be an enrolled, unrevoked key. Nonces are stored durably and duplicates are rejected. Payload size is bounded, JSON duplicate keys are rejected, and the sender field must match the authenticated agent.

Terminate TLS only at a trusted boundary that preserves verified client-certificate identity. Use network-level rate limits, connection limits, request timeouts, observability, certificate rotation, and firewall policy. Do not expose this adapter directly to the public internet without deployment review. Replay protection is bounded by the configured timestamp skew and nonce retention window. The reference HTTP server is a minimal integration adapter, not a hardened internet-facing service.

## 5. Independent interoperability testing

The protocol publishes language-neutral Ed25519 and message-envelope conformance vectors. Independently implemented Node.js and Go clients verify the signature and independently validate the version 1.0 envelope, including rejection of unsupported versions, unknown fields, and sender-asserted grants. Python also verifies both vectors. This is an initial cross-language conformance baseline, not yet a full end-to-end network interoperability certification. Extend it with additional implementations, malformed-message corpora, property-based tests, fuzzing, version-negotiation tests, and negative authorization cases before declaring broad interoperability.

## Local development sketch

Use a private local path for the SQLite database and keep signing keys outside the repository. Provision the enrollment trust root out of band. The HTTP adapter requires a server certificate, a trusted client CA, and a client certificate on every connection.

~~~python
import ssl
from bloomforce_mcp.storage import SQLiteStore
from bloomforce_mcp.transport.server import BloomforceHTTPServer
from bloomforce_mcp.messaging.schemas import validate_message

store = SQLiteStore("./private-state/bloomforce.sqlite3")
tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.load_cert_chain("server.crt", "server.key")
tls.load_verify_locations(cafile="trusted-client-ca.pem")
tls.verify_mode = ssl.CERT_REQUIRED
server = BloomforceHTTPServer(("127.0.0.1", 8443), tls, store, validate_message)
server.serve_tls()
~~~

This sketch demonstrates configuration only. It does not generate certificates, enroll remote agents, create grants, or provide production deployment hardening. Bind to loopback for local experimentation unless network exposure has been explicitly reviewed.

## Operational requirements

- Fail closed when storage, enrollment, revocation, grant verification, or policy dependencies are unavailable.
- Use separate keys for enrollment authority, grant issuer, transport identity, and audit checkpoint signing.
- Keep secrets out of messages and logs; redact sensitive payloads before audit.
- Define retention, deletion, backup encryption, disaster recovery, and key rotation.
- Pin and audit dependencies; produce reproducible build artifacts and signed release attestations.
- Require independent security review before production deployment.
- Preserve human review for high-impact actions and provide emergency revocation and rollback.

## Status vocabulary

IMPLEMENTED_REFERENCE means code exists and automated tests exercise it. DEPLOYMENT_REQUIRED means security depends on configuration or external infrastructure. NOT_CLAIMED means no claim of production assurance is made. Passing tests establish tested behavior only, not the absence of vulnerabilities.
