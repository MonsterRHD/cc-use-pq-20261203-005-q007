import { identifier, iso, record, requireThat, text, utc } from '../contracts/value.mjs';
import { parseScope } from '../observations/receipt.mjs';
import { scopeKey } from '../trust/policy.mjs';
import { activePolicy } from './policy-review.mjs';
import { evaluate } from './readiness.mjs';

const actionable = ['blocked', 'expired', 'not_yet_valid', 'conflict', 'clock_uncertain'];

export function openFinding(journal, request, at) {
  record(request, 'finding', ['id', 'operator', 'scope', 'owner']);
  identifier(request.id, 'finding.id');
  identifier(request.operator, 'finding.operator');
  identifier(request.owner, 'finding.owner');
  parseScope(request.scope);
  requireThat(!journal.latest('finding', request.id), 'finding_exists', '异常编号已使用');
  const policy = activePolicy(journal, at, at);
  const current = evaluate(journal, policy, request.scope, at);
  requireThat(actionable.includes(current.kind), 'no_findings', '当前没有可登记的明确异常');
  const subject = scopeKey(request.scope);
  let cursor = 0;
  for (let entries; (entries = journal.events('finding', undefined, at, cursor, 250)).length;) {
    cursor = entries.at(-1).seq;
    const simultaneous = entries.find(({ subject: id, body }) =>
      body.subject === subject && !journal.latest('finding-close', id, at),
    );
    requireThat(!simultaneous, 'finding_already_open', '该核验对象已有未处置的异常');
  }
  const snapshot = { policy: policy.id, at: iso(at), ...current };
  const event = journal.append('finding', request.id, at, { request, snapshot, subject });
  return { id: request.id, sequence: event.seq, snapshot };
}

export function resolveFinding(journal, request, at) {
  record(request, 'closure', ['id', 'operator', 'decision', 'reason']);
  identifier(request.id, 'closure.id');
  identifier(request.operator, 'closure.operator');
  text(request.reason, 'closure.reason', 240);
  requireThat(['recovered', 'closed'].includes(request.decision), 'invalid_choice', '处理结论无效');
  const origin = journal.latest('finding', request.id);
  requireThat(origin && !journal.latest('finding-close', request.id), 'finding_unavailable', '没有待处置的异常');
  const { request: draft, snapshot } = origin.body;
  requireThat(request.operator === draft.owner, 'wrong_owner', '须由指定责任人处置');
  let evidenceIds = [];
  let policy = snapshot.policy;
  if (request.decision === 'recovered') {
    const current = activePolicy(journal, at, at);
    const result = evaluate(journal, current, draft.scope, at);
    requireThat(result.kind === 'safe' && utc(result.capturedAt) > origin.at,
      'recovery_not_confirmed', '须提供异常登记以后采集的安全证据');
    evidenceIds = result.evidenceIds;
    policy = current.id;
  }
  const event = journal.append('finding-close', request.id, at,
    { request, findingSequence: origin.seq, evidenceIds, policy });
  return { id: request.id, sequence: event.seq, decision: request.decision, evidenceIds, policy };
}

export function findingStatus(journal, id, at) {
  const event = journal.latest('finding', id, at);
  requireThat(event, 'unknown_finding', '没有找到异常编号');
  const closed = journal.latest('finding-close', id, at);
  return {
    id, status: closed?.body.request.decision ?? 'open', owner: event.body.request.owner,
    openedAt: iso(event.at), snapshot: event.body.snapshot,
    closure: closed ? { at: iso(closed.at), ...closed.body } : null,
  };
}
