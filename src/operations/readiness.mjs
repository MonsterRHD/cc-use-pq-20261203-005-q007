import { iso, requireThat } from '../contracts/value.mjs';
import { selectedEvidence } from '../observations/inbox.mjs';
import { classify, comparable, priority, usable } from '../trust/assessment.mjs';
import { binding, inventory, scopeKey } from '../trust/policy.mjs';

export function evaluate(journal, policy, scope, instant, known = instant, { previousPolicy = null } = {}) {
  const target = binding(policy, scope);
  requireThat(target, 'unknown_scope', '此时政策未登记该站点、服务与终端组');
  const records = selectedEvidence(journal, scope, policy.id, instant, known);
  const base = { scope, policy: policy.id, at: iso(instant), knownAt: iso(known) };
  if (!records.length) {
    const past = previousPolicy && binding(previousPolicy, scope)
      ? selectedEvidence(journal, scope, previousPolicy.id, instant, known) : [];
    return {
      ...base,
      kind: past.length ? 'policy_changed' : 'missing',
      ...(past.length ? { formerPolicy: previousPolicy.id, formerEvidenceIds: past.map((entry) => entry.receipt.body.id) } : {}),
      evidenceIds: [],
    };
  }
  return evaluateEvidence(target, records, base, instant);
}

export function evaluateEvidence(target, records, base, instant) {
  const capturedAt = records[0].receipt.body.capturedAt;
  const evidenceIds = records.map(({ receipt }) => receipt.body.id).sort();
  const result = { ...base, capturedAt, evidenceIds };
  if (new Set(records.map(({ receipt }) => comparable(receipt))).size > 1) {
    return { ...result, kind: 'conflict' };
  }
  return { ...result, ...classify(records[0].receipt, target, instant) };
}

export function fleet(journal, policy, former, at, known, filters) {
  const scopes = inventory(policy, filters);
  requireThat(scopes.length > 0, 'empty_scope', '没有匹配的站点与终端组');
  const decisions = scopes.map((scope) => evaluate(journal, policy, scope, at, known, { previousPolicy: former }));
  decisions.sort((left, right) => priority(left.kind) - priority(right.kind)
     || (left.usableUntil ?? 'z').localeCompare(right.usableUntil ?? 'z')
     || scopeKey(left.scope).localeCompare(scopeKey(right.scope)));
  const counts = {};
  let earliest = null;
  for (const item of decisions) {
    counts[item.kind] = (counts[item.kind] || 0) + 1;
    if (usable(item.kind) && (earliest === null || item.usableUntil < earliest)) earliest = item.usableUntil;
  }
  return {
    at: iso(at), knownAt: iso(known), policy: policy.id, counts,
    earliestDeadline: earliest, allUsable: decisions.every((item) => usable(item.kind)), decisions,
  };
}
