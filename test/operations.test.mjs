import assert from 'node:assert/strict';
import test from 'node:test';
import { TerminalTrust } from '../src/application.mjs';
import { anchors, at, clone, keyId, observation, policy, reply, scopes, signer, time } from '../examples/lab.mjs';

function fixture(t) {
  const app = new TerminalTrust(':memory:');
  t.after(() => app.close());
  const west = signer();
  const east = signer();
  const initial = policy(west, east);
  const command = (operation, request, minute) => app.execute(operation, request, at(minute));
  const ingest = (body, received, observer = west) => command('ingest', observer.envelope(body), received);
  const ready = (scope, now) => command('readiness', { scope }, now);
  const report = () => command('verify', {}, 500);
  command('initialize', initial, 0);
  return { command, ingest, ready, report, initial, west, east };
}

function changeCandidate(initial, name, effective) {
  const candidate = clone(initial);
  candidate.id = name;
  candidate.effectiveAt = time(effective);
  candidate.profiles[1].roots = [anchors.recent];
  return candidate;
}

function olderObservation(id, stamp, leaf = 'leaf-old') {
  return observation(id, stamp, {
    scope: scopes.older,
    reply: reply(leaf, { anchor: anchors.legacy, tlsVersion: 'TLSv1.2' }),
  });
}

function schedule(id = 'swap', changes = {}) {
  return {
    id, operator: 'planner', start: time(20), end: time(40),
    targets: [{ scope: scopes.current, expectedLeaf: keyId('leaf-new') },
      { scope: scopes.older, expectedLeaf: keyId('leaf-new-legacy') }],
    ...changes,
  };
}

test('policy proposal estimates existing observations per group and activates only on its declared time', (t) => {
  const env = fixture(t);
  env.ingest(observation('existing', 3), 3);
  env.ingest(olderObservation('older-ok', 4), 4);
  const candidate = changeCandidate(env.initial, 'rotated', 20);
  const preview = env.command('policy-propose', {
    id: 'policy-review', operator: 'planner', expectedPolicy: 'initial', candidate,
  }, 6);
  const impacts = preview.impact.changes;
  const older = impacts.find(({ scope }) => scope.profile === 'older');
  assert.equal(older.current.kind, 'safe');
  assert.equal(older.estimate.kind, 'blocked');
  assert.deepEqual(older.estimate.reasons, ['anchor_not_allowed']);
  assert.equal(impacts.find(({ scope }) => scope.site === 'market-east').estimate.kind, 'missing');
  const resolution = { id: 'policy-review', operator: 'supervisor', decision: 'approve', reportDigest: preview.reportDigest };
  assert.throws(() => env.command('policy-resolve', { ...resolution, operator: 'planner' }, 8), { code: 'same_operator' });
  assert.throws(() => env.command('policy-resolve', { ...resolution, reportDigest: keyId('wrong') }, 8), { code: 'wrong_report_digest' });
  assert.equal(env.command('policy-resolve', resolution, 8).decision, 'approve');
  assert.equal(env.ready(scopes.older, 19).kind, 'safe');
  const after = env.ready(scopes.older, 20);
  assert.equal(after.kind, 'policy_changed');
  assert.deepEqual(after.formerEvidenceIds, ['older-ok']);
  const late = env.ingest(olderObservation('pre-change', 18), 22);
  assert.equal(late.policy, 'initial');
  assert.equal(env.ready(scopes.older, 22).kind, 'policy_changed');
  env.ingest(olderObservation('now-wrong', 23), 23);
  assert.equal(env.ready(scopes.older, 23).kind, 'blocked');
  assert.equal(env.command('observation', { id: 'older-ok' }, 23).verdict.kind, 'safe');
  const timeline = env.command('timeline', { scope: scopes.older, start: time(4), end: time(24) }, 24);
  assert.deepEqual(timeline.periods.map(({ kind }) => kind), ['safe', 'policy_changed', 'blocked']);
  assert.equal(timeline.periods[1].start, time(20));
  assert.equal(env.report().sequence, 8);
});

test('a competing observation invalidates approval without consuming the review decision', (t) => {
  const env = fixture(t);
  const p = { id: 'preview', operator: 'planner', expectedPolicy: 'initial', candidate: changeCandidate(env.initial, 'rev', 25) };
  env.ingest(observation('first', 2), 2);
  const old = env.command('policy-propose', p, 3);
  env.ingest(observation('second', 3, { reply: reply('different') }), 3);
  const oldReview = { id: 'preview', operator: 'reviewer', decision: 'approve', reportDigest: old.reportDigest };
  assert.throws(() => env.command('policy-resolve', oldReview, 6), { code: 'review_stale' });
  assert.equal(env.command('proposal', { id: 'preview' }, 6).resolution, null);
  assert.equal(env.command('policy-resolve', { ...oldReview, decision: 'reject' }, 7).decision, 'reject');
  assert.equal(env.command('proposal', { id: 'preview' }, 7).resolution.decision, 'reject');
  const next = env.command('policy-propose', { ...p, id: 'rechecked' }, 8);
  assert.notEqual(next.reportDigest, old.reportDigest);
  env.command('policy-resolve', { ...oldReview, id: 'rechecked', reportDigest: next.reportDigest }, 9);
  assert.equal(env.ready(scopes.current, 9).policy, 'initial');
  assert.equal(env.ready(scopes.current, 26).policy, 'rev');
  assert.equal(env.report().sequence, 8);
});

test('changing a collector key marks historical capture as needing replacement in policy preview', (t) => {
  const env = fixture(t);
  env.ingest(observation('source-old', 2), 2);
  const candidate = changeCandidate(env.initial, 'new-source', 15);
  candidate.observers[0].publicKey = signer().encoded;
  const preview = env.command('policy-propose', {
    id: 'source-change', operator: 'planner', expectedPolicy: 'initial', candidate,
  }, 3);
  const west = preview.impact.changes.find(({ scope }) => scope.site === 'market-west' && scope.profile === 'current');
  assert.equal(west.current.kind, 'safe');
  assert.deepEqual(west.estimate.refused, [{ evidence: 'source-old', reason: 'invalid_signature' }]);
  assert.equal(west.estimate.kind, 'evidence_needs_replacement');
  assert.equal(west.changes.includes('observers'), true);
});

test('maintenance gates all groups and makes reservation conflicts visible', (t) => {
  const env = fixture(t);
  env.ingest(observation('old-current', 2), 2);
  const incomplete = env.command('maintenance-check', schedule(), 3);
  assert.equal(incomplete.clear, false);
  assert.deepEqual(incomplete.targets[1].reasons, ['unsafe_baseline']);
  assert.throws(() => env.command('maintenance-book', schedule(), 3), { code: 'window_blocked' });
  env.ingest(olderObservation('old-older', 4), 4);
  const result = env.command('maintenance-book', schedule(), 7);
  assert.equal(result.clear, true);
  assert.equal(result.sequence, 4);
  const conflicting = env.command('maintenance-check', schedule('competing'), 8);
  assert.deepEqual(conflicting.targets[0].conflicts, ['swap']);
  assert.deepEqual(conflicting.targets[1].reasons, ['overlapping_maintenance']);
  const contiguous = env.command('maintenance-check', schedule('next', { start: time(40), end: time(60) }), 8);
  assert.equal(contiguous.clear, true);
  env.command('maintenance-close', { id: 'swap', operator: 'planner', decision: 'cancel' }, 9);
  const freed = env.command('maintenance-check', schedule('released'), 10);
  assert.equal(freed.clear, true);
  assert.equal(env.command('maintenance', { id: 'swap' }, 10).status, 'cancel');
  assert.equal(env.report().sequence, 5);
});

test('maintenance reports evidence and policy limits in a candidate long window', (t) => {
  const env = fixture(t);
  const short = reply('short');
  short.chain[1].notAfter = time(25);
  env.ingest(observation('short-current', 3, { reply: short }), 3);
  env.ingest(olderObservation('good-older', 4), 4);
  const preview = env.command('policy-propose', {
    id: 'switch', operator: 'planner', expectedPolicy: 'initial', candidate: changeCandidate(env.initial, 'later', 30),
  }, 5);
  env.command('policy-resolve', { id: 'switch', operator: 'reviewer', decision: 'approve', reportDigest: preview.reportDigest }, 6);
  const check = env.command('maintenance-check', schedule(), 7);
  assert.equal(check.clear, false);
  assert.deepEqual(check.targets[0].reasons, ['policy_changes_during_window', 'evidence_expires_during_window']);
  assert.deepEqual(check.targets[1].reasons, ['policy_changes_during_window']);
  assert.equal(check.targets[0].usableUntil, new Date(at(25) - 2000).toISOString());
});

test('maintenance closure requires new safe evidence on every terminal group and remains auditable', (t) => {
  const env = fixture(t);
  env.ingest(observation('former-current', 2), 2);
  env.ingest(olderObservation('former-older', 4), 4);
  env.command('maintenance-book', schedule(), 7);
  const resolution = { id: 'swap', operator: 'reviewer', decision: 'complete' };
  assert.throws(() => env.command('maintenance-close', resolution, 19), { code: 'window_not_started' });
  const replacement = reply('leaf-new');
  env.ingest(observation('earlier-new', 19, { reply: replacement }), 21);
  assert.equal(env.command('maintenance', { id: 'swap' }, 21).pending[0].reasons.includes('replacement_evidence_too_old'), true);
  env.ingest(observation('verified-new', 23, { reply: replacement }), 23);
  assert.throws(() => env.command('maintenance-close', resolution, 24), { code: 'replacement_not_confirmed' });
  assert.equal(env.command('maintenance', { id: 'swap' }, 25).pending[1].reasons.includes('unexpected_replacement'), true);
  env.ingest(olderObservation('verified-legacy', 31, 'leaf-new-legacy'), 31);
  assert.throws(() => env.command('maintenance-close', { ...resolution, operator: 'planner' }, 32), { code: 'same_operator' });
  assert.equal(env.command('maintenance', { id: 'swap' }, 41).status, 'overdue');
  const outcome = env.command('maintenance-close', resolution, 42);
  assert.equal(outcome.late, true);
  assert.deepEqual(outcome.targets.map(({ evidence }) => evidence), [['verified-new'], ['verified-legacy']]);
  assert.equal(env.command('maintenance', { id: 'swap' }, 42).status, 'complete');
  assert.equal(env.report().sequence, 8);
});

test('incident cannot be cleared by prior evidence or by another person', (t) => {
  const env = fixture(t);
  env.ingest(observation('wrong', 7, { reply: reply('leaf', { cipher: 'chacha20-poly1305' }) }), 8);
  const request = { id: 'fix', scope: scopes.current, operator: 'desk', owner: 'network' };
  const finding = env.command('finding-open', request, 10);
  assert.equal(finding.snapshot.kind, 'blocked');
  assert.throws(() => env.command('finding-open', { ...request, id: 'spare' }, 11), { code: 'finding_already_open' });
  env.ingest(observation('old-good', 9), 12);
  const recovery = { id: 'fix', decision: 'recovered', operator: 'network', reason: '重新核对了终端实测的链' };
  assert.throws(() => env.command('finding-resolve', recovery, 13), { code: 'recovery_not_confirmed' });
  env.ingest(observation('fresh-good', 15), 15);
  assert.throws(() => env.command('finding-resolve', { ...recovery, operator: 'desk' }, 16), { code: 'wrong_owner' });
  const closed = env.command('finding-resolve', recovery, 16);
  assert.deepEqual(closed.evidenceIds, ['fresh-good']);
  const after = env.command('finding', { id: 'fix' }, 16);
  assert.equal(after.status, 'recovered');
  assert.equal(after.snapshot.kind, 'blocked');
  assert.equal(after.closure.request.reason, recovery.reason);
  assert.equal(env.report().sequence, 6);
});

test('approved policy cannot invalidate a booked window without a visible change', (t) => {
  const env = fixture(t);
  env.ingest(observation('ready', 2), 2);
  env.ingest(olderObservation('ready-old', 3), 3);
  env.command('maintenance-book', schedule(), 4);
  const preview = env.command('policy-propose', {
    id: 'change', operator: 'planner', expectedPolicy: 'initial', candidate: changeCandidate(env.initial, 'next', 30),
  }, 5);
  assert.deepEqual(preview.impact.reservedWindows, [{ id: 'swap', end: time(40) }]);
  assert.throws(() => env.command('policy-resolve',
    { id: 'change', operator: 'reviewer', decision: 'approve', reportDigest: preview.reportDigest }, 6),
  { code: 'maintenance_in_progress' });
  const safer = env.command('policy-propose', {
    id: 'after-window', operator: 'planner', expectedPolicy: 'initial', candidate: changeCandidate(env.initial, 'safe-next', 40),
  }, 7);
  assert.deepEqual(safer.impact.reservedWindows, []);
  env.command('policy-resolve', {
    id: 'after-window', operator: 'reviewer', decision: 'approve', reportDigest: safer.reportDigest,
  }, 8);
  assert.equal(env.ready(scopes.current, 39).policy, 'initial');
  assert.equal(env.ready(scopes.current, 40).policy, 'safe-next');
  assert.equal(env.report().sequence, 8);
});

test('certificate use separates a verified path, a blocked path and an unobserved group', (t) => {
  const env = fixture(t);
  env.ingest(observation('one-group', 5), 5);
  env.ingest(observation('incompatible-older', 6, { scope: scopes.older }), 6);
  const root = env.command('certificate-use', { certificate: anchors.recent }, 7);
  assert.deepEqual(root.counts, { in_use: 1, seen_without_clearance: 1, unresolved: 1, other_path: 0 });
  assert.deepEqual(root.groups[0].role, ['anchor']);
  assert.equal(root.groups[0].usableUntil, time(185));
  assert.deepEqual(root.groups[1].evidence, ['incompatible-older']);
  assert.equal(root.groups[1].readiness, 'blocked');
  assert.equal(root.groups[2].scope.site, 'market-east');
  const unused = env.command('certificate-use', { certificate: anchors.unknown, site: 'market-west' }, 7);
  assert.equal(unused.counts.other_path, 1);
  assert.equal(unused.counts.unresolved, 1);
  env.ingest(observation('no-reply', 8, { reply: { kind: 'timeout' } }), 8);
  const historical = env.command('certificate-use', { certificate: anchors.recent, reference: time(7) }, 9);
  assert.deepEqual(historical.counts, root.counts);
  assert.equal(env.command('certificate-use', { certificate: anchors.recent }, 9).counts.in_use, 0);
});
