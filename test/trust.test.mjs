import assert from 'node:assert/strict';
import test from 'node:test';
import { parseInput } from '../src/contracts/json-input.mjs';
import { canonical, utc } from '../src/contracts/value.mjs';
import { authenticate, decodeEnvelope } from '../src/observations/receipt.mjs';
import { classify, diagnoseChain, matchesName } from '../src/trust/assessment.mjs';
import { binding, comparison, compilePolicy, inventory } from '../src/trust/policy.mjs';
import { bounds, changesInWindow, classifyTime, forecast } from '../src/trust/window.mjs';
import { anchors, at, certificate, clone, keyId, observation, policy,
  reply, scopes, signer, time } from '../examples/lab.mjs';

const west = signer();
const east = signer();

function assess(body, minute) {
  const compiled = compilePolicy(policy(west, east));
  const receipt = decodeEnvelope(west.envelope(body));
  return classify(receipt, authenticate(receipt, compiled), at(minute));
}

test('strict JSON parser checks nested and escaped duplicate keys and preserves null-prototype objects', () => {
  assert.deepEqual(parseInput('{"a":[1,true,null,"abc",{"x":2}]}').a.slice(0, 4), [1, true, null, 'abc']);
  assert.throws(() => parseInput('{"a":1,"\\u0061":2}'), { code: 'duplicate_json_key' });
  assert.throws(() => parseInput('{"box":{"x":1,"x":false}}'), { code: 'duplicate_json_key' });
  assert.throws(() => parseInput('[1,]'), { code: 'invalid_json' });
  assert.throws(() => parseInput('[1] {}'), { code: 'invalid_json' });
  assert.throws(() => parseInput('{"price":9e999}'), { code: 'invalid_json' });
  assert.throws(() => parseInput('['.repeat(41) + '0' + ']'.repeat(41)), { code: 'json_too_deep' });
  assert.equal(Object.getPrototypeOf(parseInput('{"__proto__":7}')), null);
  assert.equal(canonical(parseInput('{"z":2,"a":1}')), '{"a":1,"z":2}');
  assert.equal(parseInput('{"phrase":" a, { text \\"quoted\\"} "}').phrase, ' a, { text "quoted"} ');
});

test('policy rejects duplicate keys, nonexistent groups and unobservable stations', () => {
  const raw = policy(west, east);
  const duplicate = clone(raw);
  duplicate.observers[1].publicKey = duplicate.observers[0].publicKey;
  assert.throws(() => compilePolicy(duplicate), { code: 'duplicate_observer_key' });
  const missing = clone(raw);
  missing.sites[0].services[0].profiles.push('unknown');
  assert.throws(() => compilePolicy(missing), { code: 'unknown_profile' });
  const unobserved = clone(raw);
  unobserved.observers.pop();
  assert.throws(() => compilePolicy(unobserved), { code: 'unobservable_site' });
  const hostname = clone(raw);
  hostname.sites[0].services[0].hostname = '*.west.example';
  assert.throws(() => compilePolicy(hostname), { code: 'invalid_dns_name' });
  assert.throws(() => utc('2026-02-30T00:00:00.000Z'), { code: 'invalid_time' });
});

test('policy scope difference isolates groups that share a hostname or station', () => {
  const before = compilePolicy(policy(west, east));
  const next = clone(before.raw);
  next.profiles.find(({ id }) => id === 'older').roots.push(anchors.recent);
  next.sites[1].services[0].hostname = 'updated.east.example';
  const result = new Map(comparison(before, compilePolicy(next))
    .map(({ scope, kind, changes }) => [scope.site + '/' + scope.profile, { kind, changes }]));
  assert.deepEqual(result.get('market-west/current'), { kind: 'unchanged', changes: [] });
  assert.deepEqual(result.get('market-west/older'), { kind: 'changed', changes: ['profile'] });
  assert.deepEqual(result.get('market-east/current'), { kind: 'changed', changes: ['hostname'] });
  assert.equal(inventory(before, { site: 'market-west' }).length, 2);
});

test('signed envelope binds all fields, allowed station and normalized public key bytes', () => {
  const compiled = compilePolicy(policy(west, east));
  const source = observation('signed', 10);
  const valid = west.envelope(source);
  assert.equal(authenticate(decodeEnvelope(valid), compiled).profile.id, 'current');
  const changed = clone(valid);
  changed.body.clock.driftPpm = 1;
  assert.throws(() => authenticate(decodeEnvelope(changed), compiled), { code: 'invalid_signature' });
  const elsewhere = west.envelope(observation('outside', 10, { scope: scopes.annex }));
  assert.throws(() => authenticate(decodeEnvelope(elsewhere), compiled), { code: 'untrusted_observer' });
  const guessedGroup = west.envelope(observation('group', 10, { scope: { ...scopes.current, profile: 'new' } }));
  assert.throws(() => authenticate(decodeEnvelope(guessedGroup), compiled), { code: 'unknown_scope' });
  assert.throws(() => decodeEnvelope({ ...valid, signature: valid.signature + '=' }), { code: 'invalid_encoding' });
});

test('certificate names are specific to same-depth DNS wildcard and requested SNI', () => {
  assert.equal(matchesName('*.west.example', 'slots.west.example'), true);
  for (const name of ['west.example', 'a.slots.west.example', 'xwest.example', 'slots.west.example.test']) {
    assert.equal(matchesName('*.west.example', name), false, name);
  }
  const incoming = observation('wrong-sni', 4, { sni: 'public.west.example' });
  assert.deepEqual(assess(incoming, 4), { kind: 'blocked', reasons: ['sni_mismatch'] });
  const wildcard = reply('leaf-old');
  wildcard.chain[0].names = ['*.west.example'];
  assert.equal(assess(observation('wild', 4, { reply: wildcard }), 4).kind, 'safe');
  wildcard.chain[0].names = ['*.example.test'];
  assert.deepEqual(assess(observation('wild', 4, { reply: wildcard }), 4).reasons, ['identity_mismatch']);
});

test('intermediate role, link, allowed signature and declared anchor each affect the verdict', () => {
  const raw = reply('leaf');
  const compiled = compilePolicy(policy(west, east));
  const target = binding(compiled, scopes.current);
  const intermediate = raw.chain[1];
  raw.pathVerified = false;
  raw.chain[1] = certificate(intermediate.id, anchors.unknown, { usage: 'server', signature: 'ed25519' });
  const result = diagnoseChain(raw, target.service, target.profile);
  assert.deepEqual(result.issues.sort(), ['certificate_algorithm_not_allowed', 'issuer_not_ca',
    'path_link_mismatch', 'path_not_verified']);
  raw.chain[1] = { ...intermediate, id: raw.anchor };
  const wrongAnchor = diagnoseChain(raw, target.service, target.profile);
  assert.ok(wrongAnchor.issues.includes('anchor_in_presented_chain'));
  const older = assess(observation('older', 4, { scope: scopes.older, reply: reply('leaf') }), 4);
  assert.deepEqual(older.reasons.sort(), ['anchor_not_allowed', 'version_not_allowed']);
});

test('time rules combine reference, offset, drift, leaf and intermediate validity', () => {
  const observed = reply('short-intermediate');
  observed.chain[0].notAfter = time(55);
  observed.chain[1].notAfter = time(30);
  const body = observation('bound', 5, {
    reply: observed, clock: { offsetLowSeconds: -2, offsetHighSeconds: 3, driftPpm: 0 },
  });
  assert.equal(assess(body, 5).usableUntil, new Date(at(30) - 3000).toISOString());
  assert.equal(assess(body, 27).kind, 'maintenance_due');
  assert.equal(assess(body, 30).kind, 'clock_uncertain');
  assert.equal(assess(body, 31).kind, 'expired');
  observed.chain[0].notBefore = time(40);
  assert.ok(assess(body, 6).reasons.includes('empty_path_validity'));
});

test('forecast uses exclusive limits with drift and exact threshold crossings', () => {
  const zero = at(0);
  const clock = { offsetLowSeconds: -2, offsetHighSeconds: 2, driftPpm: 5_000 };
  const interval = { start: zero - 1000, end: at(500) };
  const profile = { maxEvidenceMinutes: 240, maxClockUncertaintySeconds: 7, minimumRemainingMinutes: 1 };
  const window = forecast(clock, zero, interval, profile);
  assert.equal(window.valid, true);
  assert.deepEqual(bounds(clock, zero, zero), { low: zero - 2000, high: zero + 2000 });
  assert.equal(classifyTime(clock, zero, interval, profile, window.start - 1).kind, 'clock_uncertain');
  assert.equal(classifyTime(clock, zero, interval, profile, window.start).kind, 'safe');
  assert.equal(window.deadline, 'clock_uncertainty');
  assert.equal(classifyTime(clock, zero, interval, profile, window.end - 60_000).kind, 'safe');
  assert.equal(classifyTime(clock, zero, interval, profile, window.end - 59_999).kind, 'maintenance_due');
  assert.equal(classifyTime(clock, zero, interval, profile, window.end).reason, 'uncertainty_limit');
  assert.ok(changesInWindow(clock, zero, interval, profile).includes(window.end - 59_999));
  assert.equal(classifyTime(clock, zero, interval, profile, at(240)).kind, 'evidence_stale');
});

test('terminal clock input and timeout data are explicitly scoped to the observation shape', () => {
  const invalid = observation('badclock', 8, { clock: { offsetLowSeconds: 4, offsetHighSeconds: 3, driftPpm: 1 } });
  assert.throws(() => decodeEnvelope(west.envelope(invalid)), { code: 'invalid_clock_range' });
  assert.throws(() => decodeEnvelope(west.envelope(observation('badtimeout', 8, {
    reply: { kind: 'timeout', tlsVersion: 'TLSv1.3' },
  }))), { code: 'unexpected_field' });
  const timeout = assess(observation('quiet', 10, { reply: { kind: 'timeout' } }), 10);
  assert.deepEqual(timeout, { kind: 'no_response', reasons: ['no_handshake_observed'] });
});
