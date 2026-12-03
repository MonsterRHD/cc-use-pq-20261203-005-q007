import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { anchors, keyId, observation, policy, reply, scopes, signer, time } from './lab.mjs';

const temporary = mkdtempSync(join(tmpdir(), 'market-terminal-example-'));
const database = join(temporary, 'trust.sqlite');
const west = signer();
const east = signer();

function call(command, request, minute) {
  const run = spawnSync(process.execPath, ['--disable-warning=ExperimentalWarning',
    'bin/trust.mjs', '--db', database, '--at', time(minute), command],
  { input: JSON.stringify(request), encoding: 'utf8', timeout: 5000 });
  if (run.status !== 0) throw new Error(`${command}: ${run.stderr || run.error}`);
  return JSON.parse(run.stdout);
}

try {
  call('initialize', policy(west, east), 0);
  call('ingest', west.envelope(observation('west-newer', 2)), 2);
  call('ingest', west.envelope(observation('west-compatible', 3, {
    scope: scopes.older,
    reply: reply('legacy-leaf', { anchor: anchors.legacy, tlsVersion: 'TLSv1.2' }),
  })), 3);
  const baseline = call('fleet', { site: 'market-west' }, 4);
  assert.equal(baseline.allUsable, true);
  call('maintenance-book', {
    id: 'maintenance-a', operator: 'planner', start: time(5), end: time(20),
    targets: [{ scope: scopes.current, expectedLeaf: keyId('renewed') }],
  }, 4);
  const newChain = reply('renewed');
  const captured = west.envelope(observation('new-proof', 6, { reply: newChain }));
  call('ingest', captured, 6);
  const resolved = call('maintenance-close', { id: 'maintenance-a', operator: 'reviewer', decision: 'complete' }, 7);
  assert.deepEqual(resolved.targets[0].evidence, ['new-proof']);

  const later = reply('near-expiry');
  later.chain[1].notAfter = time(15);
  call('ingest', west.envelope(observation('short-chain', 8, { reply: later })), 8);
  const uncertain = call('readiness', { scope: scopes.current }, 15);
  assert.equal(uncertain.kind, 'clock_uncertain');
  const historical = call('readiness', { scope: scopes.current, reference: time(7) }, 15);
  assert.deepEqual(historical.evidenceIds, ['new-proof']);
  const eastern = call('readiness', { scope: scopes.annex }, 15);
  assert.equal(eastern.kind, 'missing');
  const verified = call('verify', {}, 15);
  assert.equal(verified.sequence, 7);
  console.log(JSON.stringify({
    westUsableGroups: baseline.counts.safe, renewal: resolved.decision,
    clockBoundary: uncertain.kind, isolatedSite: eastern.kind, verifiedEvents: verified.sequence,
  }));
} finally {
  rmSync(temporary, { recursive: true, force: true });
}
