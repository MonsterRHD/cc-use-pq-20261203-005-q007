import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { spawn } from 'node:child_process';
import { TerminalTrust } from '../src/application.mjs';
import { fingerprint } from '../src/contracts/value.mjs';
import { anchors, at, clone, observation, policy, reply, scopes, signer, time } from '../examples/lab.mjs';

function testApp(t, disk = false) {
  let app;
  let path = ':memory:';
  if (disk) {
    const dir = mkdtempSync(join(tmpdir(), 'market-custody-'));
    path = join(dir, 'terminal.sqlite');
    t.after(() => rmSync(dir, { recursive: true, force: true }));
  }
  const west = signer();
  const east = signer();
  const setup = () => {
    app = new TerminalTrust(path);
    return app;
  };
  setup();
  t.after(() => app?.close());
  const run = (command, raw, minute) => app.execute(command, raw, at(minute));
  const ingest = (body, minute, actor = west) => run('ingest', actor.envelope(body), minute);
  const current = (minute, raw = {}) => run('readiness', { scope: scopes.current, ...raw }, minute);
  const config = policy(west, east);
  run('initialize', config, 0);
  return {
    west, east, config, run, ingest, current, path, reopen() { app.close(); setup(); },
  };
}

test('out-of-order observations retain original results without overriding the latest capture', (t) => {
  const { ingest, current, run } = testApp(t);
  const latest = observation('fresh', 18);
  const saved = ingest(latest, 20);
  const late = ingest(observation('early', 7, { reply: { kind: 'timeout' } }), 23);
  assert.equal(late.verdict.kind, 'no_response');
  assert.equal(saved.verdict.kind, 'safe');
  assert.deepEqual(current(23).evidenceIds, ['fresh']);
  assert.equal(run('observation', { id: 'early' }, 23).recordedAt, time(23));
  const actual = current(16, { reference: time(12) });
  assert.equal(actual.kind, 'missing');
  const withLaterKnowledge = current(23, { reference: time(12), knownAt: time(23) });
  assert.equal(withLaterKnowledge.kind, 'no_response');
  assert.equal(withLaterKnowledge.capturedAt, time(7));
  assert.equal(withLaterKnowledge.knownAt, time(23));
});

test('exact retransmission is idempotent and does not move the evidence or journal', (t) => {
  const env = testApp(t, true);
  const body = observation('exact', 5);
  const original = env.ingest(body, 6);
  const before = env.run('verify', {}, 6);
  env.reopen();
  const repeat = env.ingest(body, 8);
  assert.equal(repeat.duplicate, true);
  assert.equal(repeat.sequence, original.sequence);
  assert.equal(repeat.recordedAt, time(6));
  assert.deepEqual(env.run('verify', {}, 8), before);
  assert.throws(() => env.ingest({ ...body, capturedAt: time(6) }, 8), { code: 'observation_conflict' });
  assert.deepEqual(env.run('verify', {}, 8), before);
  assert.deepEqual(env.current(8).evidenceIds, ['exact']);
});

test('unverified, wrong-station and future evidence cannot change the current decision', (t) => {
  const env = testApp(t);
  env.ingest(observation('sound', 6), 6);
  const before = env.run('verify', {}, 6);
  assert.throws(() => env.ingest(observation('false-north', 7, { scope: scopes.annex }), 8),
    { code: 'untrusted_observer' });
  assert.throws(() => env.ingest(observation('wrong-key', 7), 8, env.east), { code: 'invalid_signature' });
  assert.throws(() => env.ingest(observation('future', 10), 8), { code: 'future_observation' });
  assert.deepEqual(env.current(8).evidenceIds, ['sound']);
  assert.deepEqual(env.run('verify', {}, 8), before);
  assert.throws(() => env.run('observation', { id: 'wrong-key' }, 8), { code: 'unknown_observation' });
  assert.throws(() => env.ingest(observation('too-old', 2), 45_000), { code: 'observation_too_old' });
});

test('different equal-time observations cause a conflict until newer evidence arrives', (t) => {
  const env = testApp(t);
  env.ingest(observation('same-first', 10), 10);
  env.ingest(observation('same-repeat', 10), 11);
  assert.equal(env.current(11).kind, 'safe');
  assert.deepEqual(env.current(11).evidenceIds, ['same-first', 'same-repeat']);
  env.ingest(observation('same-other', 10, { reply: reply('other-leaf') }), 14);
  assert.equal(env.current(14).kind, 'conflict');
  assert.equal(env.current(14).leaf, undefined);
  assert.deepEqual(env.current(14).evidenceIds, ['same-first', 'same-other', 'same-repeat']);
  env.ingest(observation('older', 9), 15);
  assert.equal(env.current(15).kind, 'conflict');
  env.ingest(observation('more-recent', 15), 16);
  assert.equal(env.current(16).kind, 'safe');
  assert.equal(env.current(16, { reference: time(14) }).kind, 'conflict');
});

test('fleet order and deadlines distinguish incompatibility from missing and stale evidence', (t) => {
  const env = testApp(t);
  env.ingest(observation('good', 12), 12);
  env.ingest(observation('wrong-old', 13, { scope: scopes.older }), 13);
  const fleet = env.run('fleet', {}, 15);
  assert.deepEqual(fleet.counts, { blocked: 1, missing: 1, safe: 1 });
  assert.deepEqual(fleet.decisions.map(({ kind }) => kind), ['blocked', 'missing', 'safe']);
  assert.equal(fleet.earliestDeadline, time(192));
  assert.equal(fleet.allUsable, false);
  const filtered = env.run('fleet', { site: 'market-west', profile: 'current' }, 15);
  assert.equal(filtered.allUsable, true);
  assert.equal(filtered.decisions.length, 1);
  assert.equal(env.current(192).kind, 'evidence_stale');
  assert.throws(() => env.run('fleet', { site: 'unknown' }, 15), { code: 'empty_scope' });
});

test('location and age boundaries partition the historical timeline using knowledge at each point', (t) => {
  const env = testApp(t);
  const captured = reply('end-slow');
  captured.chain[1].notAfter = time(25);
  env.ingest(observation('window', 4, {
    reply: captured, clock: { offsetLowSeconds: -2, offsetHighSeconds: 2, driftPpm: 0 },
  }), 6);
  const view = env.run('timeline', { scope: scopes.current, start: time(-1), end: time(28) }, 28);
  assert.deepEqual(view.periods.map(({ kind }) => kind),
    ['no_policy', 'missing', 'safe', 'maintenance_due', 'clock_uncertain', 'expired']);
  const byKind = Object.fromEntries(view.periods.map((period) => [period.kind, period]));
  assert.equal(byKind.missing.end, time(6));
  assert.equal(byKind.clock_uncertain.start, new Date(at(25) - 2_000).toISOString());
  assert.equal(byKind.expired.start, new Date(at(25) + 2_000).toISOString());
  for (const part of view.periods.slice(2)) {
    assert.deepEqual(part.evidenceIds, ['window']);
  }
  assert.throws(() => env.run('timeline', { scope: scopes.current, start: time(27), end: time(26) }, 28),
    { code: 'invalid_timeline' });
});

test('audit pagination binds an external head, rejects errors without writes and detects altered data', (t) => {
  const env = testApp(t, true);
  env.ingest(observation('audit-one', 6), 6);
  env.ingest(observation('audit-two', 8), 8);
  const anchor = env.run('verify', {}, 8);
  assert.equal(anchor.sequence, 3);
  const first = env.run('audit', { limit: 2, anchor }, 8);
  const second = env.run('audit', { limit: 2, after: first.next, anchor }, 8);
  assert.deepEqual(first.items.map((item) => item.kind), ['policy', 'observation']);
  assert.equal(first.next, 2);
  assert.equal(second.items[0].previous, first.items[1].digest);
  assert.equal(second.next, null);
  assert.throws(() => env.run('verify', { anchor: { ...anchor, digest: anchors.unknown } }, 8), { code: 'anchor_mismatch' });
  const outside = new DatabaseSync(env.path);
  try {
    outside.prepare("UPDATE journal SET body=json_set(body,'$.summary.verdict.kind','wrong') WHERE seq=2").run();
    assert.throws(() => env.run('verify', { anchor }, 8), { code: 'journal_corrupt' });
  } finally {
    outside.close();
  }
});

test('replay detects invented business outcome even when the local chain is recomputed', (t) => {
  const env = testApp(t, true);
  env.ingest(observation('second', 6), 6);
  const outside = new DatabaseSync(env.path);
  try {
    const row = outside.prepare('SELECT * FROM journal WHERE seq=2').get();
    const body = JSON.parse(row.body);
    body.summary.verdict.kind = 'wrong';
    const { digest, ...rest } = row;
    outside.prepare('UPDATE journal SET body=?, digest=? WHERE seq=2')
      .run(JSON.stringify(body), fingerprint({ ...rest, body }));
    assert.throws(() => env.run('verify', {}, 6), { code: 'audit_replay_failed' });
  } finally {
    outside.close();
  }
});

function asyncCli(path, command, body, minute) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ['--disable-warning=ExperimentalWarning', 'bin/trust.mjs',
      '--db', path, '--at', time(minute), command]);
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (data) => { stdout += data; });
    child.stderr.on('data', (data) => { stderr += data; });
    child.on('error', reject);
    child.on('close', (status) => resolve({ status, stdout, stderr }));
    child.stdin.end(JSON.stringify(body));
  });
}

test('independent CLI writers serialize replay decisions under the database lock', async (t) => {
  const env = testApp(t, true);
  const copy = env.west.envelope(observation('concurrent', 6));
  const responses = await Promise.all([
    asyncCli(env.path, 'ingest', copy, 6), asyncCli(env.path, 'ingest', clone(copy), 6),
  ]);
  assert.deepEqual(responses.map(({ status }) => status), [0, 0]);
  const records = responses.map(({ stdout }) => JSON.parse(stdout));
  assert.deepEqual(records.map(({ duplicate }) => duplicate).sort(), [false, true]);
  assert.deepEqual(records.map(({ sequence }) => sequence), [2, 2]);
  assert.equal(env.run('verify', {}, 7).sequence, 2);
});
