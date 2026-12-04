import { createPublicKey, verify } from 'node:crypto';
import {
  base64url, canonical, digestValue, dnsName, fingerprint, flag, identifier, list,
  number, record, requireThat, select, utc,
} from '../contracts/value.mjs';
import { binding, ciphers, signatures, versions } from '../trust/policy.mjs';

const context = 'market-terminal-trust/observation/v1\n';

export function messageFor(body) {
  return Buffer.from(context + canonical(body), 'utf8');
}

export function parseScope(raw, field = 'scope') {
  record(raw, field, ['site', 'service', 'profile']);
  for (const [key, value] of Object.entries(raw)) identifier(value, field + '.' + key);
  return raw;
}

function parseCertificate(raw, label) {
  record(raw, label, ['id', 'issuer', 'notBefore', 'notAfter', 'signature', 'usage', 'names']);
  digestValue(raw.id, label + '.id');
  digestValue(raw.issuer, label + '.issuer');
  const notBefore = utc(raw.notBefore, label + '.notBefore');
  const notAfter = utc(raw.notAfter, label + '.notAfter');
  requireThat(notAfter > notBefore, 'invalid_validity', label + ' 的证书区间无效');
  select(raw.signature, signatures, label + '.signature');
  select(raw.usage, ['server', 'ca'], label + '.usage');
  list(raw.names, label + '.names', (value, field) => dnsName(value, field, { wildcard: true }), { min: 0 });
  requireThat(raw.usage === 'server' ? raw.names.length > 0 : raw.names.length === 0,
    'invalid_usage', label + ' 的名称与证书用途矛盾');
  return raw;
}

function parseClock(raw) {
  record(raw, 'clock', ['offsetLowSeconds', 'offsetHighSeconds', 'driftPpm']);
  const low = number(raw.offsetLowSeconds, 'clock.offsetLowSeconds', -86_400, 86_400);
  const high = number(raw.offsetHighSeconds, 'clock.offsetHighSeconds', -86_400, 86_400);
  requireThat(low <= high, 'invalid_clock_range', '终端时钟区间上下界颠倒');
  number(raw.driftPpm, 'clock.driftPpm', 0, 20_000);
  return raw;
}

function parseReply(raw) {
  const fields = ['kind', 'tlsVersion', 'cipher', 'anchor', 'chain', 'pathVerified'];
  record(raw, 'reply', ['kind'], fields.slice(1));
  if (raw.kind === 'timeout') {
    record(raw, 'reply', ['kind']);
    return raw;
  }
  record(raw, 'reply', fields);
  select(raw.kind, ['handshake'], 'reply.kind');
  select(raw.tlsVersion, versions, 'reply.tlsVersion');
  select(raw.cipher, ciphers, 'reply.cipher');
  digestValue(raw.anchor, 'reply.anchor');
  flag(raw.pathVerified, 'reply.pathVerified');
  list(raw.chain, 'reply.chain', parseCertificate, { max: 8, key: (part) => part.id });
  return raw;
}

export function decodeEnvelope(raw) {
  record(raw, 'envelope', ['body', 'signature']);
  const { body } = raw;
  record(body, 'body', ['id', 'observer', 'scope', 'capturedAt', 'sni', 'clock', 'reply'],
    ['device', 'terminal']);
  identifier(body.id, 'body.id');
  identifier(body.observer, 'body.observer');
  parseScope(body.scope, 'body.scope');
  const capturedAt = utc(body.capturedAt, 'body.capturedAt');
  dnsName(body.sni, 'body.sni');
  parseClock(body.clock);
  parseReply(body.reply);
  if (Object.hasOwn(body, 'device')) identifier(body.device, 'body.device');
  if (Object.hasOwn(body, 'terminal')) identifier(body.terminal, 'body.terminal');
  const signature = base64url(raw.signature, 'signature', 64);
  return { raw, body, capturedAt, signature, digest: fingerprint(raw) };
}

export function authenticate(receipt, policy) {
  const { body } = receipt;
  const observer = policy.observers.get(body.observer);
  requireThat(observer?.sites.includes(body.scope.site), 'untrusted_observer', '采集方无此站点许可');
  const key = createPublicKey({ key: Buffer.from(observer.publicKey, 'base64url'), format: 'der', type: 'spki' });
  requireThat(verify(null, messageFor(body), key, receipt.signature), 'invalid_signature', '来件签名与登记公钥不匹配');
  const target = binding(policy, body.scope);
  requireThat(target, 'unknown_scope', '来件不属于已登记站点、服务和终端组');
  return target;
}

// A signed observation may name the physical terminal it was collected from.
// Device attribution is optional: observations without it keep representing the
// whole terminal group under the legacy group-level口径.
export function deviceOf(body) {
  if (Object.hasOwn(body, 'device') && body.device) return body.device;
  if (Object.hasOwn(body, 'terminal') && body.terminal) return body.terminal;
  return null;
}

export function observationIdentity(receipt) {
  const { body } = receipt;
  return {
    id: body.id,
    observer: body.observer,
    scope: body.scope,
    capturedAt: body.capturedAt,
    device: deviceOf(body),
    digest: receipt.digest,
  };
}
