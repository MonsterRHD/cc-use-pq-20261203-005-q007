import { digestValue, iso, number, record, requireThat } from '../contracts/value.mjs';

export function parseAnchor(raw) {
  record(raw, 'anchor', ['sequence', 'digest']);
  number(raw.sequence, 'anchor.sequence', 0, Number.MAX_SAFE_INTEGER);
  digestValue(raw.digest, 'anchor.digest');
  return raw;
}

export function publicEvent(event) {
  let outcome = {};
  switch (event.kind) {
    case 'policy':
      outcome = { policy: event.body.id, effectiveAt: iso(event.body.effectiveAt) };
      break;
    case 'observation':
      outcome = event.body.summary;
      break;
    case 'proposal':
      outcome = { reportDigest: event.body.reportDigest, candidate: event.body.impact.candidate };
      break;
    case 'policy-review':
      outcome = { decision: event.body.request.decision, proposalSequence: event.body.draftSequence };
      break;
    case 'finding':
      outcome = { snapshot: event.body.snapshot };
      break;
    case 'finding-close':
      outcome = { decision: event.body.request.decision, evidenceIds: event.body.evidenceIds };
      break;
    case 'acceptance':
      outcome = {
        id: event.body.request.id, operator: event.body.request.operator,
        policy: event.body.policy, devices: event.body.planned.length,
        renewal: event.body.renewal,
      };
      break;
    case 'acceptance-change':
      outcome = {
        id: event.subject, action: event.body.action, deviceId: event.body.deviceId,
        rosterAfter: event.body.rosterAfter, gaps: event.body.snapshot?.gaps?.length ?? 0,
      };
      break;
    case 'acceptance-close':
      outcome = event.body.outcome;
      break;
    case 'maintenance':
      outcome = { digest: event.body.digest, start: event.body.result.start, end: event.body.result.end };
      break;
    case 'maintenance-close':
      outcome = event.body.outcome;
      break;
    default:
      throw new Error('未知审计事件');
  }
  return { sequence: event.seq, at: iso(event.at), kind: event.kind, subject: event.subject,
    digest: event.digest, previous: event.previous, outcome };
}

export function auditPage(journal, raw) {
  record(raw, 'audit', [], ['after', 'limit', 'anchor']);
  const after = number(raw.after ?? 0, 'audit.after', 0, Number.MAX_SAFE_INTEGER);
  const limit = number(raw.limit ?? 50, 'audit.limit', 1, 200);
  if (raw.anchor) journal.verifyAnchor(parseAnchor(raw.anchor));
  const all = journal.page(after, limit + 1);
  const items = all.slice(0, limit).map(publicEvent);
  return { items, next: all.length > limit ? items.at(-1).sequence : null, head: journal.anchor() };
}

export function replayAudit(journal, anchor, projection) {
  const head = journal.verifyIntegrity(anchor && parseAnchor(anchor));
  let cursor = 0;
  let previousReplay = 0;
  for (let source; (source = journal.page(cursor, 200)).length;) {
    for (const event of source) {
      if (event.seq <= previousReplay) continue;
      const { kind, body, at } = event;
      replayOperation(projection, kind, body, at);
      const replayed = projection.page(event.seq - 1, 2);
      requireThat(replayed.length > 0 && replayed.length <= 2,
        'audit_replay_failed', `第 ${event.seq} 项未能重建`);
      for (const copy of replayed) {
        requireThat(journal.at(copy.seq)?.digest === copy.digest, 'audit_replay_failed', `第 ${copy.seq} 项业务摘要不匹配`);
        previousReplay = copy.seq;
      }
    }
    cursor = source.at(-1).seq;
  }
  requireThat(previousReplay === head.sequence, 'audit_replay_failed', '重放日志长度不一致');
  return head;
}

function replayOperation(projection, kind, body, at) {
  const actions = {
    proposal: 'policy-propose',
    'policy-review': 'policy-resolve',
    finding: 'finding-open',
    'finding-close': 'finding-resolve',
    maintenance: 'maintenance-book',
    'maintenance-close': 'maintenance-close',
    acceptance: 'acceptance-open',
    'acceptance-change': 'acceptance-change',
    'acceptance-close': 'acceptance-close',
  };
  if (kind === 'observation') projection.write('ingest', body.receipt, at);
  else if (kind === 'policy') projection.write(body.origin === 'initialize' ? 'initialize' : 'policy-resolve', body.request, at);
  else {
    requireThat(Object.hasOwn(actions, kind), 'unknown_event', '审计中存在未知事件');
    projection.write(actions[kind], body.request, at);
  }
}
