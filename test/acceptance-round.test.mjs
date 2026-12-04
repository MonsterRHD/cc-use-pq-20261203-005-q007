import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { TerminalTrust } from '../src/application.mjs';
import { anchors, at, keyId, observation, policy, reply as makeReply, scopes, signer, time } from '../examples/lab.mjs';

const repoRoot = join(dirname(fileURLToPath(import.meta.url)), '..');

function fixture(t) {
  const app = new TerminalTrust(':memory:');
  t.after(() => app.close());
  const west = signer();
  const east = signer();
  const initial = policy(west, east);
  const command = (operation, request, minute) => app.execute(operation, request, at(minute));
  const ingest = (body, received, observer = west) => command('ingest', observer.envelope(body), received);
  const ready = (scope, now) => command('readiness', { scope }, now);
  command('initialize', initial, 0);
  return { app, command, ingest, ready, west, east, initial };
}

// A borrowed device that still carries its original site settings: old trust
// anchor and a certificate name for the old gathering point hostname.
function oldSiteObservation(id, capture, device, tag = 'loan-original') {
  const reply = makeReply(tag, { anchor: anchors.legacy, tlsVersion: 'TLSv1.2' });
  reply.chain[0].names = ['slots.old-market.example'];
  return observation(id, capture, { device, reply });
}

function renewedObservation(id, capture, device, tag = 'renewed-q007') {
  return observation(id, capture, { device, reply: makeReply(tag) });
}

test('acceptance registers the roster and buckets completed, uncollected and non-compliant devices', (t) => {
  const env = fixture(t);
  const scope = scopes.current;
  const opened = env.command('acceptance-open', {
    id: 'acc-1', operator: 'inspector',
    devices: [
      { id: 'term-a', scope, label: '固定1号机' },
      { id: 'loan-b', scope, role: 'borrowed' },
      { id: 'loan-c', scope, borrowed: true },
    ],
  }, 5);
  assert.equal(opened.sequence, 2);
  assert.equal(opened.total, 3);
  assert.deepEqual(opened.counts, { completed: 0, non_compliant: 0, not_collected: 3 });
  assert.equal(opened.settleable, false);

  env.ingest(renewedObservation('a-pass-1', 6, 'term-a'), 6);
  env.ingest(renewedObservation('b-pass-1', 7, 'loan-b'), 7);
  env.ingest(oldSiteObservation('c-old-settings', 8, 'loan-c'), 8);

  const view = env.command('acceptance', { id: 'acc-1' }, 9);
  assert.deepEqual(view.counts, { completed: 2, non_compliant: 1, not_collected: 0 });
  const byId = Object.fromEntries(view.devices.map((device) => [device.id, device]));
  assert.equal(byId['term-a'].status, 'completed');
  assert.equal(byId['term-a'].kind, 'safe');
  assert.equal(byId['loan-b'].role, 'borrowed');
  assert.equal(byId['loan-c'].status, 'non_compliant');
  assert.deepEqual(byId['loan-c'].reasons, ['anchor_not_allowed', 'identity_mismatch']);
  assert.deepEqual(view.groups[0].state, 'non_compliant');
  assert.equal(view.settleable, false);
  assert.deepEqual(env.command('acceptance-check', { id: 'acc-1' }, 9).blockers.map((b) => b.device), ['loan-c']);

  // A newer pass from one device must not mask the problem device in the round.
  env.ingest(renewedObservation('a-pass-rereport', 10, 'term-a'), 10);
  const legacyGroup = env.ready(scope, 11);
  assert.equal(legacyGroup.kind, 'safe');
  const after = env.command('acceptance', { id: 'acc-1' }, 11);
  const a = after.devices.find((device) => device.id === 'term-a');
  const b = after.devices.find((device) => device.id === 'loan-b');
  const c = after.devices.find((device) => device.id === 'loan-c');
  assert.deepEqual(a.evidenceIds, ['a-pass-rereport']);
  assert.equal(a.capturedAt, time(10));
  assert.deepEqual(b.evidenceIds, ['b-pass-1']);
  assert.deepEqual(c.evidenceIds, ['c-old-settings']);
  assert.equal(a.usableUntil, time(190)); // capture 10 + 180 minutes evidence window
  assert.equal(after.settleable, false);
});

test('group common deadline is the intersection of every registered device evidence window', (t) => {
  const env = fixture(t);
  const scope = scopes.current;
  env.command('acceptance-open', {
    id: 'acc-window', operator: 'inspector',
    devices: [{ id: 'd1', scope }, { id: 'd2', scope }, { id: 'd3', scope }],
  }, 1);
  env.ingest(renewedObservation('d1-ok', 2, 'd1'), 2);   // usableUntil time(182)
  env.ingest(renewedObservation('d2-ok', 5, 'd2'), 5);   // time(185)
  env.ingest(renewedObservation('d3-ok', 9, 'd3'), 9);   // time(189)
  const view = env.command('acceptance', { id: 'acc-window' }, 10);
  assert.equal(view.counts.completed, 3);
  assert.equal(view.commonUntil, time(182));
  assert.equal(view.groups[0].commonUntil, time(182));
  assert.ok(view.commonRemainingMs === at(182) - at(10));
  assert.equal(view.settleable, true);
});

test('approved removal snapshots the original gaps and added devices must earn their own evidence', (t) => {
  const env = fixture(t);
  const scope = scopes.current;
  env.command('acceptance-open', {
    id: 'acc-changes', operator: 'inspector', renewal: null,
    devices: [
      { id: 'keep-1', scope },
      { id: 'loan-out', scope, role: 'borrowed' },
      { id: 'loan-wait', scope, role: 'borrowed' },
    ],
  }, 1);
  env.ingest(renewedObservation('keep-1-ok', 2, 'keep-1'), 2);
  env.ingest(oldSiteObservation('loan-out-bad', 3, 'loan-out'), 3);

  const removed = env.command('acceptance-change', {
    id: 'acc-changes', operator: 'ops-lead', action: 'remove',
    device: 'loan-out', reason: '借用机保留原站设置且无法整改，正式退回',
  }, 4);
  assert.equal(removed.action, 'remove');
  assert.deepEqual(removed.snapshot.gaps.map((gap) => gap.device).sort(), ['loan-out', 'loan-wait']);
  const outGap = removed.snapshot.gaps.find((gap) => gap.device === 'loan-out');
  assert.equal(outGap.kind, 'blocked');
  assert.deepEqual(outGap.reasons, ['anchor_not_allowed', 'identity_mismatch']);
  assert.deepEqual(removed.roster.map((d) => d.id).sort(), ['keep-1', 'loan-wait']);
  assert.throws(() => env.command('acceptance-change', {
    id: 'acc-changes', operator: 'ops-lead', action: 'remove', device: 'loan-out', reason: 'again',
  }, 5), { code: 'device_not_rostered' });

  const added = env.command('acceptance-change', {
    id: 'acc-changes', operator: 'ops-lead', action: 'add', reason: '补入完成新根配置的备用机',
    device: { id: 'loan-in', scope, role: 'borrowed', label: '补入机 C1', expectedLeaf: keyId('renewed-q007') },
  }, 6);
  assert.deepEqual(added.counts, { completed: 1, non_compliant: 0, not_collected: 2 });
  assert.throws(() => env.command('acceptance-change', {
    id: 'acc-changes', operator: 'ops-lead', action: 'add',
    device: { id: 'loan-out', scope },
  }, 7), { code: 'device_reused' });

  const view = env.command('acceptance', { id: 'acc-changes' }, 7);
  assert.deepEqual(view.planned.map((d) => d.id), ['keep-1', 'loan-out', 'loan-wait']);
  assert.deepEqual(view.devices.map((d) => d.id).sort(), ['keep-1', 'loan-in', 'loan-wait']);
  assert.equal(view.changes.length, 2);
  assert.equal(view.changes[0].snapshot.devices.length, 3);
  assert.equal(view.changes[0].snapshot.devices.find((d) => d.id === 'loan-out').status, 'non_compliant');
  assert.equal(view.changes[1].snapshot.devices.length, 2);
  assert.equal(view.changes[1].snapshot.gaps.map((g) => g.device).join(','), 'loan-wait');
  assert.equal(view.changes[1].afterSnapshot.devices.length, 3);
  assert.equal(view.changes[1].afterSnapshot.gaps.map((g) => g.device).sort().join(','), 'loan-in,loan-wait');
  const incoming = view.devices.find((d) => d.id === 'loan-in');
  assert.equal(incoming.status, 'not_collected');
  assert.deepEqual(incoming.evidenceIds, []);
  assert.equal(incoming.expectedLeaf, keyId('renewed-q007'));

  assert.throws(() => env.command('acceptance-close', {
    id: 'acc-changes', operator: 'supervisor', decision: 'complete',
  }, 8), { code: 'acceptance_not_settleable' });

  env.ingest(renewedObservation('loan-wait-ok', 9, 'loan-wait'), 9);
  env.ingest(renewedObservation('loan-in-ok', 10, 'loan-in'), 10);
  const ready = env.command('acceptance', { id: 'acc-changes' }, 11);
  assert.deepEqual(ready.counts, { completed: 3, non_compliant: 0, not_collected: 0 });
  assert.equal(ready.commonUntil, time(182)); // keep-1 capture 2 is the common bound

  const closed = env.command('acceptance-close', {
    id: 'acc-changes', operator: 'supervisor', decision: 'complete',
  }, 11);
  assert.equal(closed.decision, 'complete');
  assert.deepEqual(closed.devices.map((d) => [d.id, d.evidence, d.leaf]), [
    ['keep-1', ['keep-1-ok'], keyId('renewed-q007')],
    ['loan-in', ['loan-in-ok'], keyId('renewed-q007')],
    ['loan-wait', ['loan-wait-ok'], keyId('renewed-q007')],
  ]);
  assert.deepEqual(closed.changes.map((c) => [c.action, c.deviceId]), [
    ['remove', 'loan-out'], ['add', 'loan-in'],
  ]);
  assert.throws(() => env.command('acceptance-close', {
    id: 'acc-changes', operator: 'supervisor', decision: 'complete',
  }, 12), { code: 'acceptance_closed' });

  const after = env.command('acceptance', { id: 'acc-changes' }, 12);
  assert.equal(after.status, 'complete');
  assert.equal(after.closure.decision, 'complete');
  assert.equal(after.changes.length, 2);
  assert.equal(after.planned.length, 3); // original plan stays reviewable

  const report = env.command('verify', {}, 12);
  assert.equal(report.sequence, 9);
  const page = env.command('audit', { limit: 50 }, 12);
  assert.deepEqual(page.items.map((item) => item.kind).filter((kind) => kind.startsWith('acceptance')),
    ['acceptance', 'acceptance-change', 'acceptance-change', 'acceptance-close']);
});

test('cancel records the round and validation rejects malformed rosters', (t) => {
  const env = fixture(t);
  const scope = scopes.current;
  env.command('acceptance-open', { id: 'acc-cancel', operator: 'inspector', devices: [{ id: 'd1', scope }] }, 1);
  const canceled = env.command('acceptance-close', {
    id: 'acc-cancel', operator: 'inspector', decision: 'cancel', reason: '现场验收改期',
  }, 2);
  assert.equal(canceled.decision, 'cancel');
  assert.equal(env.command('acceptance', { id: 'acc-cancel' }, 2).status, 'cancel');

  assert.throws(() => env.command('acceptance-open', {
    id: 'acc-cancel', operator: 'inspector', devices: [{ id: 'd2', scope }],
  }, 3), { code: 'acceptance_exists' });
  assert.throws(() => env.command('acceptance-open', {
    id: 'acc-bad-scope', operator: 'inspector',
    devices: [{ id: 'd2', scope: { site: 'market-west', service: 'appointments', profile: 'ghost' } }],
  }, 3), { code: 'unknown_scope' });
  assert.throws(() => env.command('acceptance-open', {
    id: 'acc-empty', operator: 'inspector', devices: [],
  }, 3), { code: 'invalid_roster' });
  assert.throws(() => env.command('acceptance-open', {
    id: 'acc-dup', operator: 'inspector',
    devices: [{ id: 'd1', scope }, { id: 'd1', scope }],
  }, 3), { code: 'duplicate_device' });
  assert.throws(() => env.command('acceptance', { id: 'missing' }, 3), { code: 'unknown_acceptance' });
  assert.throws(() => env.command('acceptance-change', {
    id: 'acc-cancel', operator: 'ops', action: 'remove', device: 'd1',
  }, 3), { code: 'acceptance_closed' });
  assert.throws(() => env.command('acceptance-close', {
    id: 'acc-cancel', operator: 'inspector', decision: 'maybe',
  }, 3), { code: 'invalid_choice' });
});

test('groups not covered by a per-device round keep the group-level evidence口径', (t) => {
  const env = fixture(t);
  env.ingest(observation('group-only', 3), 3);
  env.ingest(observation('legacy-group', 4, {
    scope: scopes.older,
    reply: makeReply('legacy-leaf', { anchor: anchors.legacy, tlsVersion: 'TLSv1.2' }),
  }), 4);
  assert.deepEqual(env.ready(scopes.current, 5).evidenceIds, ['group-only']);
  assert.equal(env.ready(scopes.older, 5).kind, 'safe');

  env.command('acceptance-open', {
    id: 'acc-per-device', operator: 'inspector',
    devices: [{ id: 'terminal-x', scope: scopes.current }],
  }, 5);
  const view = env.command('acceptance', { id: 'acc-per-device' }, 5);
  // An unsigned-by-device group observation cannot prove a specific device.
  assert.equal(view.devices[0].status, 'not_collected');
  assert.deepEqual(view.devices[0].evidenceIds, []);
  // The legacy group view is unchanged and still sees the group observation.
  assert.deepEqual(env.ready(scopes.current, 5).evidenceIds, ['group-only']);
  const westFleet = env.command('fleet', { site: 'market-west' }, 5);
  assert.equal(westFleet.allUsable, true);
  const allFleet = env.command('fleet', {}, 5);
  assert.equal(allFleet.counts.missing, 1); // market-east has no evidence and no round
});

test('observation accepts the terminal alias field and signed evidence stays attributable', (t) => {
  const env = fixture(t);
  const body = observation('alias-evidence', 6, { terminal: 'term-alias', reply: makeReply('renewed-q007') });
  env.ingest(body, 6);
  env.command('acceptance-open', {
    id: 'acc-alias', operator: 'inspector',
    terminals: [{ id: 'term-alias', scope: scopes.current }],
  }, 7);
  const view = env.command('acceptance', { id: 'acc-alias' }, 7);
  assert.equal(view.devices[0].status, 'completed');
  assert.deepEqual(view.devices[0].evidenceIds, ['alias-evidence']);
});

test('alternative command names route to the same acceptance boundary', (t) => {
  const env = fixture(t);
  const opened = env.command('device-acceptance-open', {
    id: 'acc-alias-cmd', operator: 'inspector',
    devices: [{ id: 'd1', scope: scopes.current }],
  }, 1);
  assert.equal(opened.id, 'acc-alias-cmd');
  env.ingest(renewedObservation('d1-ok', 2, 'd1'), 2);
  const view = env.command('device-acceptance', { id: 'acc-alias-cmd' }, 3);
  assert.equal(view.devices[0].status, 'completed');
  const closed = env.command('acceptance-close', { id: 'acc-alias-cmd', operator: 'supervisor', decision: 'complete' }, 3);
  assert.equal(closed.decision, 'complete');
  // acceptance-remove/add are adapted into an approval change request.
  const env2 = fixture(t);
  env2.command('acceptance-register', {
    id: 'acc-action-alias', operator: 'inspector',
    devices: [{ id: 'd1', scope: scopes.current }, { id: 'd2', scope: scopes.current }],
  }, 1);
  const removed = env2.command('acceptance-remove', {
    id: 'acc-action-alias', operator: 'ops', device: 'd2', reason: '退回',
  }, 2);
  assert.equal(removed.action, 'remove');
  assert.deepEqual(removed.roster.map((d) => d.id), ['d1']);
  const added = env2.command('acceptance-add', {
    id: 'acc-action-alias', operator: 'ops',
    device: { id: 'd3', scope: scopes.current }, reason: '补入',
  }, 3);
  assert.equal(added.action, 'add');
  assert.deepEqual(added.roster.map((d) => d.id).sort(), ['d1', 'd3']);
});

test('roster and change parsing accept compact and aliased request shapes', (t) => {
  const env = fixture(t);
  env.command('acceptance-open', {
    id: 'acc-shapes', operator: 'inspector', scope: scopes.current,
    deviceIds: ['dev-one', { deviceId: 'dev-two' }],
  }, 1);
  const view = env.command('acceptance', { id: 'acc-shapes' }, 1);
  assert.deepEqual(view.planned.map((d) => d.id), ['dev-one', 'dev-two']);
  assert.ok(view.planned.every((d) => d.scope.site === 'market-west'));
  const removed = env.command('acceptance-change', {
    id: 'acc-shapes', operator: 'ops', action: 'remove',
    device: { id: 'dev-one' }, reason: '移出',
  }, 2);
  assert.deepEqual(removed.roster.map((d) => d.id), ['dev-two']);
  const added = env.command('acceptance-change', {
    id: 'acc-shapes', operator: 'ops', action: 'add', scope: scopes.current,
    device: 'dev-three', reason: '补入',
  }, 3);
  assert.deepEqual(added.roster.map((d) => d.id), ['dev-three', 'dev-two']);
});

test('the project scenario script registers the interleaved round and settles the renewal', () => {
  const run = spawnSync(process.execPath,
    ['--disable-warning=ExperimentalWarning', join(repoRoot, 'examples', 'device-acceptance.mjs')],
    { cwd: repoRoot, encoding: 'utf8', timeout: 60_000 });
  assert.equal(run.status, 0, run.stderr || run.stdout);
  const reportPath = join(repoRoot, 'data', 'q007-device-acceptance-report.json');
  assert.ok(existsSync(reportPath));
  const report = JSON.parse(readFileSync(reportPath, 'utf8'));
  assert.equal(report.summary.acceptanceSettled, true);
  assert.equal(report.summary.renewalClosed, true);
  assert.deepEqual(report.summary.plannedMembers, ['term-a1', 'term-a2', 'loan-b1', 'loan-b2']);
  assert.deepEqual(report.summary.currentMembers.sort(), ['loan-b2', 'loan-c1', 'term-a1', 'term-a2']);
  assert.deepEqual(report.summary.deviceCounts, { completed: 4, non_compliant: 0, not_collected: 0 });
  assert.equal(report.summary.commonUntil, time(192));
  assert.equal(report.summary.auditSequence, 15);
  assert.ok(existsSync(join(repoRoot, 'data', 'q007-device-acceptance.sqlite')));
});
