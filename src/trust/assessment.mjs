import { fingerprint, utc } from '../contracts/value.mjs';
import { classifyTime } from './window.mjs';

export function matchesName(certificateName, hostname) {
  if (!certificateName.startsWith('*.')) return certificateName === hostname;
  const base = certificateName.slice(2);
  if (!hostname.endsWith('.' + base)) return false;
  return hostname.split('.').length === base.split('.').length + 1;
}

export function diagnoseChain(reply, service, profile) {
  const { chain, anchor } = reply;
  const issues = [];
  const leaf = chain[0];
  if (!reply.pathVerified) issues.push('path_not_verified');
  if (!profile.roots.includes(anchor)) issues.push('anchor_not_allowed');
  if (chain.length > profile.maxChain) issues.push('path_too_long');
  if (leaf.usage !== 'server') issues.push('leaf_not_server');
  if (!leaf.names.some((name) => matchesName(name, service.hostname))) issues.push('identity_mismatch');
  if (!profile.versions.includes(reply.tlsVersion)) issues.push('version_not_allowed');
  if (!profile.ciphers.includes(reply.cipher)) issues.push('cipher_not_allowed');
  if (chain.some((part) => part.id === anchor)) issues.push('anchor_in_presented_chain');

  let start = -Infinity;
  let end = Infinity;
  for (const [index, part] of chain.entries()) {
    if (index > 0 && part.usage !== 'ca') issues.push('issuer_not_ca');
    const expected = chain[index + 1]?.id ?? anchor;
    if (part.issuer !== expected) issues.push('path_link_mismatch');
    if (!profile.signatures.includes(part.signature)) issues.push('certificate_algorithm_not_allowed');
    start = Math.max(start, utc(part.notBefore));
    end = Math.min(end, utc(part.notAfter));
  }
  if (start >= end) issues.push('empty_path_validity');
  return {
    issues: [...new Set(issues)],
    start,
    end,
    leaf: leaf.id,
    anchor,
    chain: chain.map((part) => part.id),
  };
}

export function classify(receipt, target, at) {
  const { body, capturedAt } = receipt;
  const { reply, clock } = body;
  const { service, profile } = target;
  if (body.sni !== service.hostname) {
    return { kind: 'blocked', reasons: ['sni_mismatch'] };
  }
  if (reply.kind === 'timeout') return { kind: 'no_response', reasons: ['no_handshake_observed'] };
  const chain = diagnoseChain(reply, service, profile);
  const identity = { leaf: chain.leaf, anchor: chain.anchor, chain: chain.chain };
  if (chain.issues.length) return { kind: 'blocked', reasons: chain.issues, ...identity };
  return { ...classifyTime(clock, capturedAt, chain, profile, at), ...identity };
}

export function comparable(receipt) {
  const { sni, clock, reply } = receipt.body;
  return fingerprint({ sni, clock, reply });
}

export function usable(kind) {
  return ['safe', 'maintenance_due'].includes(kind);
}

export function priority(kind) {
  if (['blocked', 'expired', 'not_yet_valid', 'conflict'].includes(kind)) return 0;
  if (['missing', 'no_response', 'evidence_stale', 'clock_uncertain', 'policy_changed'].includes(kind)) return 1;
  if (kind === 'maintenance_due') return 2;
  return 3;
}
