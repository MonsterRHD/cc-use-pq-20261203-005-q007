import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { observation, policy, scopes, signer, time } from '../examples/lab.mjs';

function cli(args, input) {
  return spawnSync(process.execPath, ['--disable-warning=ExperimentalWarning', 'bin/trust.mjs', ...args],
    { input, encoding: 'utf8', timeout: 5000 });
}

test('CLI validates content before creating a database and reports user-friendly errors', (t) => {
  const work = mkdtempSync(join(tmpdir(), 'market-cli-'));
  t.after(() => rmSync(work, { recursive: true, force: true }));
  const db = join(work, 'main.sqlite');
  const malformed = cli(['--db', db, 'readiness'], '{"scope":{},"scope":{}}');
  assert.equal(malformed.status, 2);
  assert.equal(JSON.parse(malformed.stderr).error, 'duplicate_json_key');
  assert.equal(existsSync(db), false);
  const invalid = cli(['--db', db, 'readiness'], Buffer.from([0xff]));
  assert.equal(invalid.status, 2);
  assert.equal(JSON.parse(invalid.stderr).error, 'invalid_utf8');
  assert.equal(existsSync(db), false);
  const large = cli(['--db', db, 'readiness'], ' '.repeat(512 * 1024 + 1));
  assert.equal(large.status, 2);
  assert.equal(JSON.parse(large.stderr).error, 'input_too_large');
  assert.equal(existsSync(db), false);
  assert.equal(cli(['--help']).status, 0);
  assert.equal(cli(['--db', db, '--db', db, 'readiness']).status, 2);
});

test('CLI writes and reads compatible evidence across separate processes', (t) => {
  const work = mkdtempSync(join(tmpdir(), 'market-cli-'));
  t.after(() => rmSync(work, { recursive: true, force: true }));
  const db = join(work, 'main.sqlite');
  const west = signer();
  const east = signer();
  function call(command, input, offset) {
    const result = cli(['--db', db, '--at', time(offset), command], JSON.stringify(input));
    assert.equal(result.status, 0, result.stderr);
    return JSON.parse(result.stdout);
  }
  const registered = call('initialize', policy(west, east), 0);
  assert.equal(registered.policy, 'initial');
  const received = call('ingest', west.envelope(observation('fresh', 1)), 2);
  assert.equal(received.recordedAt, time(2));
  assert.equal(received.verdict.kind, 'safe');
  const ready = call('readiness', { scope: scopes.current }, 7);
  assert.deepEqual(ready.evidenceIds, ['fresh']);
  assert.equal(ready.kind, 'safe');
  const annex = call('readiness', { scope: scopes.annex }, 7);
  assert.equal(annex.kind, 'missing');
  const head = call('verify', {}, 7);
  const page = call('audit', { anchor: head, after: 1 }, 7);
  assert.equal(page.items.length, 1);
  assert.equal(page.items[0].kind, 'observation');
  assert.equal(page.items[0].outcome.id, 'fresh');
  assert.equal(page.items[0].outcome.reply, undefined);
  assert.deepEqual(page.head, head);
});
