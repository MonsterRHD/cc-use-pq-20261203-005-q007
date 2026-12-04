import { DatabaseSync } from 'node:sqlite';
import { canonical, fingerprint, requireThat } from '../contracts/value.mjs';

const genesis = '0'.repeat(64);
const schema = `
  CREATE TABLE IF NOT EXISTS journal (
    seq INTEGER PRIMARY KEY,
    at INTEGER NOT NULL,
    kind TEXT NOT NULL,
    subject TEXT NOT NULL,
    body TEXT NOT NULL CHECK (json_valid(body)),
    previous TEXT NOT NULL,
    digest TEXT NOT NULL UNIQUE
  ) STRICT;
  CREATE INDEX IF NOT EXISTS journal_kind_subject ON journal(kind, subject, at, seq);
  CREATE INDEX IF NOT EXISTS journal_kind_time ON journal(kind, at, seq);
  CREATE UNIQUE INDEX IF NOT EXISTS unique_observation
      ON journal(json_extract(body,'$.receipt.body.id')) WHERE kind='observation';
`;

const stored = (row) => row ? { ...row, body: JSON.parse(row.body) } : null;

export class Journal {
  #db;
  #writing = false;

  constructor(path) {
    this.#db = new DatabaseSync(path);
    try {
      this.#db.exec('PRAGMA busy_timeout = 5000; PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL;');
      this.#db.exec(schema);
    } catch (error) {
      this.#db.close();
      throw error;
    }
  }

  close() {
    this.#db.close();
  }

  atomic(operation) {
    this.#db.exec('BEGIN IMMEDIATE');
    this.#writing = true;
    try {
      const result = operation();
      this.#db.exec('COMMIT');
      return result;
    } catch (error) {
      this.#db.exec('ROLLBACK');
      throw error;
    } finally {
      this.#writing = false;
    }
  }

  snapshot(operation) {
    this.#db.exec('BEGIN');
    try {
      const result = operation();
      this.#db.exec('COMMIT');
      return result;
    } catch (error) {
      this.#db.exec('ROLLBACK');
      throw error;
    }
  }

  policiesAt(instant, known, latestOnly = true) {
    const statement = this.#db.prepare(
      "SELECT * FROM journal WHERE kind='policy' AND at<=? AND json_extract(body,'$.effectiveAt')<=? " +
      "ORDER BY json_extract(body,'$.effectiveAt') DESC, seq DESC" + (latestOnly ? ' LIMIT 1' : ''),
    );
    return latestOnly ? stored(statement.get(known, instant)) : statement.all(known, instant).map(stored);
  }

  observationCandidates(subject, capture, known, policy) {
    const condition = "kind='observation' AND subject=? AND at<=? " +
      "AND json_extract(body,'$.capturedAt')<=? AND json_extract(body,'$.policyId')=?";
    const first = this.#db.prepare(
      "SELECT MAX(json_extract(body,'$.capturedAt')) AS captured FROM journal WHERE " + condition,
    ).get(subject, known, capture, policy);
    if (first.captured === null) return [];
    return this.#db.prepare(
      'SELECT * FROM journal WHERE ' + condition + " AND json_extract(body,'$.capturedAt')=? ORDER BY seq",
    ).all(subject, known, capture, policy, first.captured).map(stored);
  }

  deviceObservationCandidates(subject, device, capture, known, policy) {
    const attribution = "COALESCE(json_extract(body,'$.identity.device')," +
      "json_extract(body,'$.receipt.body.device'),json_extract(body,'$.receipt.body.terminal'))";
    const condition = "kind='observation' AND subject=? AND at<=? " +
      "AND json_extract(body,'$.capturedAt')<=? AND json_extract(body,'$.policyId')=? AND " + attribution + '=?';
    const first = this.#db.prepare(
      'SELECT MAX(json_extract(body,\'$.capturedAt\')) AS captured FROM journal WHERE ' + condition,
    ).get(subject, known, capture, policy, device);
    if (first.captured === null) return [];
    return this.#db.prepare(
      'SELECT * FROM journal WHERE ' + condition + " AND json_extract(body,'$.capturedAt')=? ORDER BY seq",
    ).all(subject, known, capture, policy, device, first.captured).map(stored);
  }

  head() {
    return stored(this.#db.prepare('SELECT * FROM journal ORDER BY seq DESC LIMIT 1').get());
  }

  append(kind, subject, at, body) {
    requireThat(this.#writing, 'unsafe_write', '事务外不能写入审计日志');
    const last = this.head();
    requireThat(!last || at >= last.at, 'backdated_operation', '办理时间早于已有的最后操作');
    const seq = (last?.seq ?? 0) + 1;
    const previous = last?.digest ?? genesis;
    const digest = fingerprint({ seq, kind, subject, at, body, previous });
    this.#db.prepare('INSERT INTO journal(seq,at,kind,subject,body,previous,digest) VALUES (?,?,?,?,?,?,?)')
      .run(seq, at, kind, subject, canonical(body), previous, digest);
    return { seq, at, kind, subject, body, previous, digest };
  }

  observation(id) {
    return stored(this.#db.prepare(
      "SELECT * FROM journal WHERE kind='observation' AND json_extract(body,'$.receipt.body.id')=?",
    ).get(id));
  }

  latest(kind, subject, at = Number.MAX_SAFE_INTEGER) {
    return stored(this.#db.prepare(
      'SELECT * FROM journal WHERE kind=? AND subject=? AND at<=? ORDER BY at DESC, seq DESC LIMIT 1',
    ).get(kind, subject, at));
  }

  events(kind, subject, at = Number.MAX_SAFE_INTEGER, after = 0, limit = 1000) {
    if (subject === undefined) {
      return this.#db.prepare('SELECT * FROM journal WHERE kind=? AND at<=? AND seq>? ORDER BY seq LIMIT ?')
        .all(kind, at, after, limit).map(stored);
    }
    return this.#db.prepare('SELECT * FROM journal WHERE kind=? AND subject=? AND at<=? AND seq>? ORDER BY seq LIMIT ?')
      .all(kind, subject, at, after, limit).map(stored);
  }

  page(after = 0, limit = 50) {
    return this.#db.prepare('SELECT * FROM journal WHERE seq>? ORDER BY seq LIMIT ?').all(after, limit).map(stored);
  }

  at(sequence) {
    return stored(this.#db.prepare('SELECT * FROM journal WHERE seq=?').get(sequence));
  }

  anchor() {
    const head = this.head();
    return { sequence: head?.seq ?? 0, digest: head?.digest ?? genesis };
  }

  verifyAnchor(anchor) {
    const expected = anchor.sequence === 0 ? genesis : this.at(anchor.sequence)?.digest;
    requireThat(expected === anchor.digest, 'anchor_mismatch', '独立保留的日志锚点不匹配');
  }

  verifyIntegrity(anchor) {
    if (anchor) this.verifyAnchor(anchor);
    let sequence = 0;
    let previous = genesis;
    let lastAt = 0;
    for (let events = this.page(sequence, 200); events.length; events = this.page(sequence, 200)) {
      for (const event of events) {
        const { digest, ...unsigned } = event;
        requireThat(event.seq === sequence + 1 && event.previous === previous && event.at >= lastAt &&
          digest === fingerprint(unsigned), 'journal_corrupt', `日志第 ${event.seq} 项不连续或内容不匹配`);
        sequence = event.seq;
        previous = digest;
        lastAt = event.at;
      }
    }
    return { sequence, digest: previous };
  }
}
