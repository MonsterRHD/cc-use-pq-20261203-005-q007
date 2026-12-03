import { digestValue, fingerprint, identifier, iso, list, record, requireThat, utc } from '../contracts/value.mjs';
import { parseScope } from '../observations/receipt.mjs';
import { usable } from '../trust/assessment.mjs';
import { binding, scopeKey } from '../trust/policy.mjs';
import { activePolicy } from './policy-review.mjs';
import { evaluate } from './readiness.mjs';
import { openReservations } from '../store/work-ledger.mjs';

function parseWindow(raw) {
  record(raw, 'maintenance', ['id', 'operator', 'start', 'end', 'targets']);
  identifier(raw.id, 'maintenance.id');
  identifier(raw.operator, 'maintenance.operator');
  const start = utc(raw.start, 'maintenance.start');
  const end = utc(raw.end, 'maintenance.end');
  requireThat(start < end && end - start <= 8 * 60 * 60_000, 'invalid_maintenance_window',
    '维护窗口必须为正且不能超过八小时');
  list(raw.targets, 'maintenance.targets', (item, label) => {
    record(item, label, ['scope', 'expectedLeaf']);
    parseScope(item.scope, label + '.scope');
    digestValue(item.expectedLeaf, label + '.expectedLeaf');
    return item;
  }, { max: 40, key: ({ scope }) => scopeKey(scope) });
  return { start, end };
}

export function inspectMaintenance(journal, request, at) {
  const { start, end } = parseWindow(request);
  requireThat(start >= at, 'window_started', '只能安排未来或此刻开始的维护');
  const active = activePolicy(journal, at, at);
  const atEnd = activePolicy(journal, end - 1, at);
  const reserved = openReservations(journal, at);
  const targets = request.targets.map(({ scope, expectedLeaf }) => {
    requireThat(binding(active, scope), 'unknown_scope', '维护目标不在现行政策中');
    const readiness = evaluate(journal, active, scope, at);
    const conflicts = reserved.filter(({ body }) =>
      body.start < end && body.end > start && body.request.targets.some((target) =>
        scopeKey(target.scope) === scopeKey(scope),
      ),
    ).map(({ subject }) => subject);
    const reasons = [];
    if (atEnd.id !== active.id) reasons.push('policy_changes_during_window');
    if (!usable(readiness.kind)) reasons.push('unsafe_baseline');
    if (readiness.usableUntil && utc(readiness.usableUntil) < end) reasons.push('evidence_expires_during_window');
    if (readiness.leaf === expectedLeaf) reasons.push('replacement_already_observed');
    if (conflicts.length) reasons.push('overlapping_maintenance');
    return {
      scope, expectedLeaf, currentLeaf: readiness.leaf ?? null,
      compatibility: readiness.kind, evidence: readiness.evidenceIds,
      usableUntil: readiness.usableUntil ?? null, reasons, conflicts,
    };
  });
  targets.sort((left, right) => scopeKey(left.scope).localeCompare(scopeKey(right.scope)));
  return { policy: active.id, start: request.start, end: request.end,
    targets, clear: targets.every((target) => !target.reasons.length) };
}

export function bookMaintenance(journal, request, at) {
  requireThat(!journal.latest('maintenance', request.id), 'window_exists', '维护编号已使用');
  const result = inspectMaintenance(journal, request, at);
  requireThat(result.clear, 'window_blocked', '所选维护窗口未满足安全依据、政策或预约条件');
  const { start, end } = parseWindow(request);
  const digest = fingerprint(result);
  const event = journal.append('maintenance', request.id, at, { request, result, start, end, digest });
  return { id: request.id, sequence: event.seq, digest, ...result };
}

function completionTargets(journal, entry, at) {
  const policy = activePolicy(journal, at, at);
  return entry.body.request.targets.map(({ scope, expectedLeaf }) => {
    if (!binding(policy, scope)) return { scope, reasons: ['scope_removed'], evidence: [] };
    const observation = evaluate(journal, policy, scope, at);
    const reasons = [];
    if (policy.id !== entry.body.result.policy) reasons.push('policy_changed');
    if (observation.kind !== 'safe') reasons.push('replacement_not_safe');
    if (observation.leaf !== expectedLeaf) reasons.push('unexpected_replacement');
    if (!observation.capturedAt || utc(observation.capturedAt) < entry.body.start) reasons.push('replacement_evidence_too_old');
    return { scope, reasons, evidence: observation.evidenceIds, readiness: observation.kind };
  });
}

export function closeMaintenance(journal, request, at) {
  record(request, 'closure', ['id', 'operator', 'decision']);
  identifier(request.id, 'closure.id');
  identifier(request.operator, 'closure.operator');
  requireThat(['complete', 'cancel'].includes(request.decision), 'invalid_choice', '维护只能确认完成或取消');
  const entry = journal.latest('maintenance', request.id);
  requireThat(entry && !journal.latest('maintenance-close', request.id), 'window_unavailable', '没有可办理的维护');
  requireThat(request.operator !== entry.body.request.operator || request.decision === 'cancel',
    'same_operator', '完成确认须由另一位值班员办理');
  let targets = [];
  if (request.decision === 'complete') {
    requireThat(at >= entry.body.start, 'window_not_started', '窗口开始之前不能确认完成');
    targets = completionTargets(journal, entry, at);
    requireThat(targets.every(({ reasons }) => !reasons.length), 'replacement_not_confirmed',
      '有终端组还没有新的安全证书证据');
  }
  const outcome = {
    id: request.id, decision: request.decision, targets,
    late: at >= entry.body.end, closedAt: iso(at),
  };
  const event = journal.append('maintenance-close', request.id, at,
    { request, outcome, reservationSequence: entry.seq });
  return { sequence: event.seq, ...outcome };
}

export function maintenanceStatus(journal, id, at) {
  const entry = journal.latest('maintenance', id, at);
  requireThat(entry, 'unknown_window', '没有找到维护预约');
  const closure = journal.latest('maintenance-close', id, at);
  const status = closure?.body.outcome.decision ??
    (at < entry.body.start ? 'reserved' : at < entry.body.end ? 'open' : 'overdue');
  return {
    id, status, reservation: entry.body.result, digest: entry.body.digest,
    result: closure?.body.outcome ?? null,
    pending: !closure && at >= entry.body.start ? completionTargets(journal, entry, at) : [],
  };
}
