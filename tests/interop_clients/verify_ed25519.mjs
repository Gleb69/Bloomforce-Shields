// Independent Node.js implementation of the Bloomforce Ed25519 wire vector.
import { readFileSync } from 'node:fs';
import { createPublicKey, verify } from 'node:crypto';
import assert from 'node:assert/strict';
const vector = JSON.parse(readFileSync(new URL('../interop_vectors/ed25519_identity_v1.json', import.meta.url)));
const raw = Buffer.from(vector.public_key_b64, 'base64');
const spkiPrefix = Buffer.from('302a300506032b6570032100', 'hex');
const key = createPublicKey({ key: Buffer.concat([spkiPrefix, raw]), format: 'der', type: 'spki' });
const valid = verify(null, Buffer.from(vector.signed_payload_utf8, 'utf8'), key, Buffer.from(vector.signature_b64, 'base64'));
assert.equal(valid, true, 'independent Node client must verify the published Ed25519 vector');
assert.equal(verify(null, Buffer.from(vector.signed_payload_utf8 + 'x'), key, Buffer.from(vector.signature_b64, 'base64')), false);
console.log('Independent Node.js Ed25519 interoperability vector: PASS');
