import { generateKeyPairSync, sign } from 'node:crypto';
import { iso, minute, sha256 } from '../src/contracts/value.mjs';
import { messageFor } from '../src/observations/receipt.mjs';

export const start = Date.parse('2026-11-30T07:00:00.000Z');
export const at = (offset) => start + offset * minute;
export const time = (offset) => iso(at(offset));

export const scopes = {
  current: { site: 'market-west', service: 'appointments', profile: 'current' },
  older: { site: 'market-west', service: 'appointments', profile: 'older' },
  annex: { site: 'market-east', service: 'appointments', profile: 'current' },
};

export const keyId = (name) => sha256('synthetic terminal certificate ' + name);
export const anchors = { recent: keyId('root-current'), legacy: keyId('root-legacy'), unknown: keyId('root-other') };

export function signer() {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const encoded = publicKey.export({ type: 'spki', format: 'der' }).toString('base64url');
  return { encoded, envelope(body) { return { body, signature: sign(null, messageFor(body), privateKey).toString('base64url') }; } };
}

export function policy(west, east, changes = {}) {
  const standard = {
    roots: [anchors.recent],
    versions: ['TLSv1.2', 'TLSv1.3'],
    signatures: ['ecdsa-sha256', 'rsa-sha256'],
    ciphers: ['aes-128-gcm', 'aes-256-gcm'],
    maxChain: 3,
    maxEvidenceMinutes: 180,
    maxClockUncertaintySeconds: 60,
    minimumRemainingMinutes: 15,
  };
  return {
    id: 'initial', effectiveAt: time(0),
    observers: [
      { id: 'desk-west', publicKey: west.encoded, sites: ['market-west'] },
      { id: 'desk-east', publicKey: east.encoded, sites: ['market-east'] },
    ],
    profiles: [
      { ...standard, id: 'current' },
      { ...structuredClone(standard), id: 'older', roots: [anchors.legacy], versions: ['TLSv1.2'] },
    ],
    sites: [
      { id: 'market-west', services: [{ id: 'appointments', hostname: 'slots.west.example', profiles: ['current', 'older'] }] },
      { id: 'market-east', services: [{ id: 'appointments', hostname: 'slots.east.example', profiles: ['current'] }] },
    ],
    ...changes,
  };
}

export function certificate(id, issuer, options = {}) {
  return { id, issuer, notBefore: time(-20), notAfter: time(240), signature: 'ecdsa-sha256',
    usage: 'server', names: ['slots.west.example'], ...options };
}

export function reply(tag, overrides = {}) {
  const inter = keyId('signing-intermediate');
  const anchor = overrides.anchor ?? anchors.recent;
  return {
    kind: 'handshake', anchor, pathVerified: true, tlsVersion: 'TLSv1.3', cipher: 'aes-128-gcm',
    chain: [certificate(keyId(tag), inter), certificate(inter, anchor, { usage: 'ca', names: [] })],
    ...overrides,
  };
}

export function observation(id, capture, options = {}) {
  return {
    id, observer: 'desk-west', scope: scopes.current, capturedAt: time(capture),
    sni: 'slots.west.example', clock: { offsetLowSeconds: -2, offsetHighSeconds: 2, driftPpm: 0 },
    reply: reply('leaf-old'),
    ...options,
  };
}

export function clone(value) {
  return structuredClone(value);
}
