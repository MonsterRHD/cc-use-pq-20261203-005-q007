import { createPublicKey } from 'node:crypto';
import {
  base64url, digestValue, dnsName, fingerprint, identifier, list, number, record, requireThat,
  select, utc,
} from '../contracts/value.mjs';

export const versions = ['TLSv1.2', 'TLSv1.3'];
export const signatures = ['rsa-sha256', 'rsa-sha384', 'ecdsa-sha256', 'ecdsa-sha384', 'ed25519'];
export const ciphers = ['aes-128-gcm', 'aes-256-gcm', 'chacha20-poly1305'];

function parseObserver(raw, label) {
  record(raw, label, ['id', 'publicKey', 'sites']);
  identifier(raw.id, label + '.id');
  const der = base64url(raw.publicKey, label + '.publicKey');
  let key;
  try {
    key = createPublicKey({ key: der, format: 'der', type: 'spki' });
  } catch {
    requireThat(false, 'invalid_observer_key', label + ' 公钥无法读取');
  }
  requireThat(key.asymmetricKeyType === 'ed25519' && key.export({ format: 'der', type: 'spki' }).equals(der),
    'invalid_observer_key', label + ' 需要规范编码的 Ed25519 公钥');
  list(raw.sites, label + '.sites', identifier);
  return raw;
}

function parseProfile(raw, label) {
  record(raw, label, ['id', 'roots', 'versions', 'signatures', 'ciphers', 'maxChain',
    'maxEvidenceMinutes', 'maxClockUncertaintySeconds', 'minimumRemainingMinutes']);
  identifier(raw.id, label + '.id');
  list(raw.roots, label + '.roots', digestValue);
  list(raw.versions, label + '.versions', (value) => select(value, versions, label + '.versions'));
  list(raw.signatures, label + '.signatures', (value) => select(value, signatures, label + '.signatures'));
  list(raw.ciphers, label + '.ciphers', (value) => select(value, ciphers, label + '.ciphers'));
  number(raw.maxChain, label + '.maxChain', 1, 6);
  number(raw.maxEvidenceMinutes, label + '.maxEvidenceMinutes', 1, 10_080);
  number(raw.maxClockUncertaintySeconds, label + '.maxClockUncertaintySeconds', 1, 3_600);
  number(raw.minimumRemainingMinutes, label + '.minimumRemainingMinutes', 0, 10_080);
  return raw;
}

function parseSite(raw, label) {
  record(raw, label, ['id', 'services']);
  identifier(raw.id, label + '.id');
  list(raw.services, label + '.services', (service, child) => {
    record(service, child, ['id', 'hostname', 'profiles']);
    identifier(service.id, child + '.id');
    dnsName(service.hostname, child + '.hostname');
    list(service.profiles, child + '.profiles', identifier, { max: 12 });
    return service;
  }, { key: (service) => service.id, max: 40 });
  return raw;
}

function indexById(items) {
  return new Map(items.map((item) => [item.id, item]));
}

export function compilePolicy(raw) {
  record(raw, 'policy', ['id', 'effectiveAt', 'observers', 'profiles', 'sites']);
  identifier(raw.id, 'policy.id');
  const effectiveAt = utc(raw.effectiveAt, 'policy.effectiveAt');
  const observers = indexById(list(raw.observers, 'policy.observers', parseObserver,
    { key: (observer) => observer.id }));
  const profiles = indexById(list(raw.profiles, 'policy.profiles', parseProfile,
    { key: (profile) => profile.id }));
  const sites = indexById(list(raw.sites, 'policy.sites', parseSite, { key: (site) => site.id }));
  const uniqueKeys = new Set();
  for (const observer of observers.values()) {
    requireThat(!uniqueKeys.has(observer.publicKey), 'duplicate_observer_key', '不同采集者不能共享公钥');
    uniqueKeys.add(observer.publicKey);
    for (const site of observer.sites) {
      requireThat(sites.has(site), 'unknown_site', `采集者 ${observer.id} 引用了未知站点 ${site}`);
    }
  }
  for (const site of sites.values()) {
    requireThat([...observers.values()].some((observer) => observer.sites.includes(site.id)),
      'unobservable_site', `站点 ${site.id} 没有可提交来件的采集者`);
    for (const service of site.services) {
      for (const profile of service.profiles) {
        requireThat(profiles.has(profile), 'unknown_profile', `服务 ${service.id} 引用了未知终端组 ${profile}`);
      }
    }
  }
  return { raw, effectiveAt, id: raw.id, digest: fingerprint(raw), observers, profiles, sites };
}

export function binding(policy, scope) {
  const site = policy.sites.get(scope.site);
  const service = site?.services.find((item) => item.id === scope.service);
  if (!service?.profiles.includes(scope.profile)) return null;
  return { site, service, profile: policy.profiles.get(scope.profile) };
}

export function inventory(policy, filters = {}) {
  const scopes = [];
  for (const site of policy.sites.values()) {
    if (filters.site && filters.site !== site.id) continue;
    for (const service of site.services) {
      if (filters.service && filters.service !== service.id) continue;
      for (const profile of service.profiles) {
        if (filters.profile && filters.profile !== profile) continue;
        scopes.push({ site: site.id, service: service.id, profile });
      }
    }
  }
  return scopes.sort((left, right) => scopeKey(left).localeCompare(scopeKey(right)));
}

export function scopeKey({ site, service, profile }) {
  return `${site}/${service}/${profile}`;
}

export function comparison(before, after) {
  const previous = new Map(inventory(before).map((scope) => [scopeKey(scope), scope]));
  const next = new Map(inventory(after).map((scope) => [scopeKey(scope), scope]));
  const keys = [...new Set([...previous.keys(), ...next.keys()])].sort();
  return keys.map((key) => {
    const scope = next.get(key) || previous.get(key);
    const oldBinding = binding(before, scope);
    const newBinding = binding(after, scope);
    if (!oldBinding) return { scope, kind: 'added' };
    if (!newBinding) return { scope, kind: 'removed' };
    const oldObservers = observersFor(before, scope.site);
    const newObservers = observersFor(after, scope.site);
    const changes = [];
    if (oldBinding.service.hostname !== newBinding.service.hostname) changes.push('hostname');
    if (fingerprint(oldBinding.profile) !== fingerprint(newBinding.profile)) changes.push('profile');
    if (fingerprint(oldObservers) !== fingerprint(newObservers)) changes.push('observers');
    return { scope, kind: changes.length ? 'changed' : 'unchanged', changes };
  });
}

function observersFor(policy, site) {
  return [...policy.observers.values()].filter((observer) => observer.sites.includes(site))
    .map((observer) => [observer.id, observer.publicKey]).sort(([left], [right]) => left.localeCompare(right));
}
