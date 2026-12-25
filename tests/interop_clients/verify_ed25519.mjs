// Independent Node.js implementation of Bloomforce protocol conformance vectors.
import { readFileSync } from 'node:fs';
import { createPublicKey, verify } from 'node:crypto';
import assert from 'node:assert/strict';
const read = name => JSON.parse(readFileSync(new URL('../interop_vectors/' + name, import.meta.url)));
const vector = read('ed25519_identity_v1.json');
const raw = Buffer.from(vector.public_key_b64, 'base64');
const spkiPrefix = Buffer.from('302a300506032b6570032100', 'hex');
const key = createPublicKey({ key: Buffer.concat([spkiPrefix, raw]), format: 'der', type: 'spki' });
assert.equal(verify(null, Buffer.from(vector.signed_payload_utf8, 'utf8'), key, Buffer.from(vector.signature_b64, 'base64')), true);
assert.equal(verify(null, Buffer.from(vector.signed_payload_utf8 + 'x'), key, Buffer.from(vector.signature_b64, 'base64')), false);

const exactKeys = (value, expected) => value && typeof value === 'object' && !Array.isArray(value) &&
  JSON.stringify(Object.keys(value).sort()) === JSON.stringify([...expected].sort());
const stringArray = value => Array.isArray(value) && value.every(item => typeof item === 'string');
function validEnvelope(m) {
  if (!exactKeys(m, ['protocol_version','message_id','sender_id','recipient_id','message_type','timestamp','payload','provenance','permissions'])) return false;
  if (m.protocol_version !== '1.0' || !['INFORMATION_EXCHANGE','CAPABILITY_REQUEST','INCIDENT_REPORT','ACKNOWLEDGEMENT'].includes(m.message_type)) return false;
  if (![m.message_id,m.sender_id,m.recipient_id].every(v => typeof v === 'string' && v.trim().length > 0)) return false;
  if (typeof m.timestamp !== 'string' || !Number.isFinite(Date.parse(m.timestamp)) || !/(Z|[+-][0-9]{2}:[0-9]{2})$/.test(m.timestamp)) return false;
  const p = m.payload;
  if (!exactKeys(p, ['content','classification','source','confidence','evidence_references'].filter(k => k in (p ?? {})))) return false;
  if (typeof p.content !== 'string' || !['PUBLIC','UNTRUSTED','SENSITIVE','RESTRICTED'].includes(p.classification) ||
      !['LOW','MODERATE','HIGH','CONFIRMED'].includes(p.confidence)) return false;
  if ('source' in p && typeof p.source !== 'string') return false;
  if ('evidence_references' in p && !stringArray(p.evidence_references)) return false;
  if (!exactKeys(m.provenance, ['origin','integrity_verified','evidence_references']) ||
      typeof m.provenance.origin !== 'string' || typeof m.provenance.integrity_verified !== 'boolean' ||
      !stringArray(m.provenance.evidence_references)) return false;
  const perms = m.permissions;
  if (!exactKeys(perms, ['requested','granted']) || !stringArray(perms.requested) || !stringArray(perms.granted)) return false;
  const capabilities = ['READ_PUBLIC_INFORMATION','SUBMIT_SANITIZED_EVENT'];
  return [...perms.requested,...perms.granted].every(c => capabilities.includes(c)) && perms.granted.length === 0;
}
const envelope = read('message_envelope_v1.json');
assert.equal(validEnvelope(envelope), true, 'valid v1 envelope must be accepted');
for (const mutate of [m => { m.permissions.granted = ['ADMIN']; }, m => { m.protocol_version = '2.0'; }, m => { m.unrecognized = true; }]) {
  const invalid = structuredClone(envelope); mutate(invalid);
  assert.equal(validEnvelope(invalid), false, 'invalid envelope must be rejected');
}
console.log('Independent Node.js Ed25519 and message-envelope vectors: PASS');
