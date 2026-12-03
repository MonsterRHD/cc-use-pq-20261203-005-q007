import { ContractError, fingerprint, identifier, iso, record, requireThat, utc } from '../contracts/value.mjs';
import { authenticate } from '../observations/receipt.mjs';
import { selectedEvidence } from '../observations/inbox.mjs';
import { comparison, compilePolicy, inventory, scopeKey } from '../trust/policy.mjs';
import { evaluate, evaluateEvidence } from './readiness.mjs';
import { canActivateAt } from '../store/work-ledger.mjs';

const policySubject = 'register';

export function activePolicy(journal, effectiveAt, knownAt) {
  const event = journal.policiesAt(effectiveAt, knownAt);
  requireThat(event, 'no_policy', '该时间没有生效的登记政策');
  return compilePolicy(event.body.policy);
}

export function previousPolicy(journal, current, knownAt) {
  const event = journal.policiesAt(current.effectiveAt - 1, knownAt);
  return event ? compilePolicy(event.body.policy) : null;
}

export function initializePolicy(journal, raw, at) {
  const compiled = compilePolicy(raw);
  requireThat(!journal.latest('policy', policySubject), 'already_initialized', '初始政策已登记');
  requireThat(compiled.effectiveAt <= at, 'initial_policy_in_future', '初始政策的生效不能晚于登记');
  const event = journal.append('policy', policySubject, at, {
    policy: raw, effectiveAt: compiled.effectiveAt, id: compiled.id, request: raw, origin: 'initialize',
  });
  return { policy: compiled.id, sequence: event.seq, digest: compiled.digest };
}

function publishedPolicy(journal, id) {
  // Effective policies are strictly ordered and bounded by journal size.
  return journal.policiesAt(Number.MAX_SAFE_INTEGER, Number.MAX_SAFE_INTEGER, false)
    .find((event) => event.body.id === id);
}

function checkCandidate(journal, latest, candidate, at) {
  requireThat(candidate.id !== latest.id && !publishedPolicy(journal, candidate.id),
    'policy_exists', '政策编号已使用');
  requireThat(candidate.effectiveAt > latest.effectiveAt && candidate.effectiveAt >= at,
    'invalid_activation', '新政策须晚于前版生效且不能追溯');
}

function assessCandidate(journal, old, candidate, scope, at) {
  const current = evaluate(journal, old, scope, at);
  const records = selectedEvidence(journal, scope, old.id, at);
  if (!records.length) return { current, estimate: { kind: 'missing', evidenceIds: [] } };
  const accepted = [];
  const refused = [];
  let target;
  for (const item of records) {
    try {
      target = authenticate(item.receipt, candidate);
      accepted.push(item);
    } catch (error) {
      if (!(error instanceof ContractError)) throw error;
      refused.push({ evidence: item.receipt.body.id, reason: error.code });
    }
  }
  const effectiveAt = iso(candidate.effectiveAt);
  if (refused.length) return { current, estimate: { kind: 'evidence_needs_replacement', refused, effectiveAt } };
  const estimate = evaluateEvidence(target, accepted, { at: effectiveAt }, candidate.effectiveAt);
  return { current, estimate };
}

function report(journal, old, candidate, at) {
  const oldScopes = new Set(inventory(old).map(scopeKey));
  return {
    current: old.id,
    candidate: candidate.id,
    policyDigest: candidate.digest,
    relativeTo: iso(at),
    reservedWindows: canActivateAt(journal, candidate.effectiveAt, at),
    changes: comparison(old, candidate).map((item) => {
      if (!oldScopes.has(scopeKey(item.scope))) return { ...item, estimate: { kind: 'new_scope' } };
      if (item.kind === 'removed') {
        return { ...item, former: evaluate(journal, old, item.scope, at) };
      }
      return { ...item, ...assessCandidate(journal, old, candidate, item.scope, at) };
    }),
  };
}

export function proposePolicy(journal, request, at) {
  record(request, 'proposal', ['id', 'operator', 'expectedPolicy', 'candidate']);
  identifier(request.id, 'proposal.id');
  identifier(request.operator, 'proposal.operator');
  identifier(request.expectedPolicy, 'proposal.expectedPolicy');
  requireThat(!journal.latest('proposal', request.id), 'proposal_exists', '提案编号已使用');
  const current = activePolicy(journal, at, at);
  const scheduled = activePolicy(journal, Number.MAX_SAFE_INTEGER, at);
  requireThat(current.id === request.expectedPolicy && scheduled.id === current.id,
    'unexpected_policy', '现行政策改变或已有待生效政策');
  const candidate = compilePolicy(request.candidate);
  checkCandidate(journal, current, candidate, at);
  const impact = report(journal, current, candidate, at);
  const reportDigest = fingerprint(impact);
  const event = journal.append('proposal', request.id, at, { request, impact, reportDigest });
  return { sequence: event.seq, impact, reportDigest };
}

export function resolvePolicy(journal, request, at) {
  record(request, 'review', ['id', 'operator', 'decision', 'reportDigest']);
  identifier(request.id, 'review.id');
  identifier(request.operator, 'review.operator');
  requireThat(['approve', 'reject'].includes(request.decision), 'invalid_choice', '审核只能批准或退回');
  const event = journal.latest('proposal', request.id);
  requireThat(event, 'unknown_proposal', '没有此政策提案');
  requireThat(!journal.latest('policy-review', request.id), 'reviewed_proposal', '提案已审核');
  const { request: draft, reportDigest } = event.body;
  requireThat(request.operator !== draft.operator, 'same_operator', '提案者和审核者必须不同');
  requireThat(request.reportDigest === reportDigest, 'wrong_report_digest', '审核的预览摘要不匹配');
  if (request.decision === 'approve') {
    const old = activePolicy(journal, at, at);
    const scheduled = activePolicy(journal, Number.MAX_SAFE_INTEGER, at);
    requireThat(old.id === draft.expectedPolicy && scheduled.id === old.id, 'unexpected_policy', '政策或生效排期已变化');
    const candidate = compilePolicy(draft.candidate);
    checkCandidate(journal, old, candidate, at);
    requireThat(!canActivateAt(journal, candidate.effectiveAt, at).length,
      'maintenance_in_progress', '候选生效会切断已预约维护，请重新安排生效时间');
    // Compare against the original preview instant, then check the newest
    // evidence known at approval, including observations received at the same instant.
    const refreshed = report(journal, old, candidate, event.at);
    const newEvidence = comparison(old, candidate).some(({ scope }) => {
      const cap = selectedEvidence(journal, scope, old.id, at, at);
      return cap.some((entry) => utc(entry.recordedAt) > event.at || entry.sequence > event.seq);
    });
    requireThat(!newEvidence && fingerprint(refreshed) === reportDigest, 'review_stale', '有新证据影响预览，请重新提案');
    journal.append('policy', policySubject, at, {
      policy: candidate.raw, effectiveAt: candidate.effectiveAt, id: candidate.id,
      request, origin: 'approve',
    });
  }
  const outcome = journal.append('policy-review', request.id, at, { request, draftSequence: event.seq });
  return { sequence: outcome.seq, id: request.id, decision: request.decision, reportDigest };
}

export function showProposal(journal, id) {
  const event = journal.latest('proposal', id);
  requireThat(event, 'unknown_proposal', '没有此政策提案');
  const review = journal.latest('policy-review', id);
  return {
    sequence: event.seq, id, proposedAt: iso(event.at), ...event.body,
    resolution: review ? { sequence: review.seq, ...review.body.request } : null,
  };
}
