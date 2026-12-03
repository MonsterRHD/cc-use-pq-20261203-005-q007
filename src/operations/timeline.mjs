import { day, iso, record, requireThat, utc } from '../contracts/value.mjs';
import { selectedEvidence } from '../observations/inbox.mjs';
import { parseScope } from '../observations/receipt.mjs';
import { diagnoseChain } from '../trust/assessment.mjs';
import { binding, compilePolicy, scopeKey } from '../trust/policy.mjs';
import { changesInWindow } from '../trust/window.mjs';
import { previousPolicy } from './policy-review.mjs';
import { evaluate } from './readiness.mjs';

const largestWindow = 14 * day;

function pages(journal, kind, scope, at, consume) {
  let cursor = 0;
  for (let entries; (entries = journal.events(kind, scope, at, cursor, 250)).length;) {
    cursor = entries.at(-1).seq;
    for (const event of entries) consume(event);
  }
}

function archiveBoundaries(journal, scope, first, last) {
  const times = new Set([first, last]);
  const include = (instant) => {
    if (first < instant && instant < last) times.add(instant);
  };
  const policies = journal.policiesAt(last, last, false);
  for (const event of policies) include(Math.max(event.body.effectiveAt, event.at));
  pages(journal, 'observation', scopeKey(scope), last, (item) => include(item.at));
  requireThat(times.size <= 2000, 'too_many_intervals', '时间区间包含过多事件，请缩短查询范围');
  return times;
}

function fillTimeBoundaries(journal, scope, times) {
  const changes = [...times].sort((left, right) => left - right);
  for (let index = 0; index < changes.length - 1; index++) {
    const first = changes[index];
    const last = changes[index + 1];
    const event = journal.policiesAt(first, first);
    if (!event) continue;
    const policy = compilePolicy(event.body.policy);
    const target = binding(policy, scope);
    if (!target) continue;
    const [entry] = selectedEvidence(journal, scope, policy.id, first);
    if (!entry || entry.receipt.body.reply.kind !== 'handshake') continue;
    const { receipt } = entry;
    const diagnosis = diagnoseChain(receipt.body.reply, target.service, target.profile);
    if (diagnosis.issues.length) continue;
    const shifts = changesInWindow(receipt.body.clock, receipt.capturedAt, diagnosis, target.profile);
    for (const instant of shifts) {
      if (first < instant && instant < last) times.add(instant);
    }
  }
  requireThat(times.size <= 5000, 'too_many_intervals', '时间区间包含过多变化，请缩短查询范围');
  return [...times].sort((left, right) => left - right);
}

function period(journal, scope, start, end) {
  const event = journal.policiesAt(start, start);
  const base = { start: iso(start), end: iso(end) };
  if (!event) return { ...base, kind: 'no_policy', policy: null, evidenceIds: [] };
  const policy = compilePolicy(event.body.policy);
  if (!binding(policy, scope)) return { ...base, kind: 'not_registered', policy: policy.id, evidenceIds: [] };
  const previous = previousPolicy(journal, policy, start);
  const result = evaluate(journal, policy, scope, start, start, { previousPolicy: previous });
  return {
    ...base, kind: result.kind, policy: result.policy, evidenceIds: result.evidenceIds,
    reason: result.reason ?? result.reasons ?? null,
  };
}

function sameDecision(left, right) {
  return left.kind === right.kind && left.policy === right.policy &&
    JSON.stringify(left.reason) === JSON.stringify(right.reason) &&
    JSON.stringify(left.evidenceIds) === JSON.stringify(right.evidenceIds);
}

export function timeline(journal, raw) {
  record(raw, 'timeline', ['scope', 'start', 'end']);
  const scope = parseScope(raw.scope);
  const first = utc(raw.start, 'timeline.start');
  const last = utc(raw.end, 'timeline.end');
  requireThat(last > first && last - first <= largestWindow, 'invalid_timeline',
    '查询范围必须为正，且不超过十四日');
  const boundaries = fillTimeBoundaries(journal, scope, archiveBoundaries(journal, scope, first, last));
  const periods = [];
  for (let index = 0; index < boundaries.length - 1; index++) {
    const next = period(journal, scope, boundaries[index], boundaries[index + 1]);
    const previous = periods.at(-1);
    if (previous && sameDecision(previous, next)) previous.end = next.end;
    else periods.push(next);
  }
  return { scope, periods };
}
