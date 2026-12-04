import { digestValue, identifier, iso, record, requireThat, text } from '../contracts/value.mjs';
import { parseScope } from '../observations/receipt.mjs';
import { selectedDeviceEvidence } from '../observations/inbox.mjs';
import { usable } from '../trust/assessment.mjs';
import { binding, scopeKey } from '../trust/policy.mjs';
import { activePolicy } from './policy-review.mjs';
import { evaluateEvidence } from './readiness.mjs';

// A device acceptance round is the per-terminal counterpart of a certificate
// renewal. A round registers exactly the physical devices that must be proven
// usable in this renewal. Evidence is attributed to a device by the optional
// signed `device` (or `terminal`) field on the observation. Groups without a
// round keep the legacy group-level evaluation elsewhere.

function parseDevice(raw, label, defaultScope = null) {
  if (typeof raw === 'string') {
    identifier(raw, label + '.id');
    requireThat(defaultScope, 'missing_scope', `${label} 作为字符串登记时必须提供默认 scope`);
    return { id: raw, scope: defaultScope, label: null, role: 'fixed', borrowed: false, expectedLeaf: null };
  }
  record(raw, label, [], ['id', 'deviceId', 'terminalId', 'scope', 'label', 'name', 'note',
    'role', 'type', 'borrowed', 'expectedLeaf']);
  const rawId = raw.id ?? raw.deviceId ?? raw.terminalId;
  requireThat(rawId !== undefined && rawId !== null, 'missing_field', `${label} 缺少设备 id`);
  const id = identifier(rawId, label + '.id');
  const scope = raw.scope ? parseScope(raw.scope, label + '.scope') : defaultScope;
  requireThat(scope, 'missing_scope', `${label} 缺少 scope`);
  let labelText = null;
  if (Object.hasOwn(raw, 'label')) labelText = text(raw.label, label + '.label', 80);
  else if (Object.hasOwn(raw, 'name')) labelText = text(raw.name, label + '.name', 80);
  let role = 'fixed';
  if (Object.hasOwn(raw, 'role')) role = requireChoice(raw.role, ['fixed', 'borrowed'], label + '.role');
  if (Object.hasOwn(raw, 'type')) role = requireChoice(raw.type, ['fixed', 'borrowed'], label + '.type');
  let borrowed = role === 'borrowed';
  if (Object.hasOwn(raw, 'borrowed')) {
    requireThat(typeof raw.borrowed === 'boolean', 'invalid_flag', label + '.borrowed 必须是布尔值');
    borrowed = raw.borrowed || borrowed;
    if (borrowed) role = 'borrowed';
  }
  const expectedLeaf = Object.hasOwn(raw, 'expectedLeaf')
    ? digestValue(raw.expectedLeaf, label + '.expectedLeaf') : null;
  return { id, scope, label: labelText, role, borrowed, expectedLeaf };
}

function requireChoice(value, choices, field) {
  requireThat(choices.includes(value), 'invalid_choice', `${field} 不在允许值中`);
  return value;
}

function parseOpen(request) {
  record(request, 'acceptance', ['id', 'operator'], [
    'devices', 'terminals', 'members', 'deviceIds', 'terminalIds', 'scope', 'title', 'name', 'note',
    'renewal', 'renewalId', 'maintenance', 'maintenanceId',
  ]);
  const id = identifier(request.id, 'acceptance.id');
  const operator = identifier(request.operator, 'acceptance.operator');
  const defaultScope = request.scope ? parseScope(request.scope, 'acceptance.scope') : null;
  const rawDevices = request.devices ?? request.terminals ?? request.members ?? request.deviceIds ?? request.terminalIds;
  requireThat(Array.isArray(rawDevices) && rawDevices.length >= 1 && rawDevices.length <= 64,
    'invalid_roster', '验收轮次需要登记 1 至 64 台设备');
  const devices = rawDevices.map((item, index) =>
    parseDevice(item, `acceptance.devices[${index}]`, defaultScope));
  const ids = new Set(devices.map((device) => device.id));
  requireThat(ids.size === devices.length, 'duplicate_device', '同一轮次内设备标识重复');
  let title = null;
  if (Object.hasOwn(request, 'title')) title = text(request.title, 'acceptance.title', 120);
  else if (Object.hasOwn(request, 'name')) title = text(request.name, 'acceptance.name', 120);
  const renewal = request.renewal ?? request.renewalId ?? request.maintenance ?? request.maintenanceId ?? null;
  if (renewal !== null) identifier(renewal, 'acceptance.renewal');
  return { id, operator, title, renewal, devices };
}

function parseChange(request) {
  record(request, 'acceptance-change', ['id', 'operator', 'action'], [
    'reason', 'note', 'device', 'deviceId', 'terminal', 'terminalId', 'scope', 'approver',
  ]);
  const id = identifier(request.id, 'acceptance.id');
  const operator = identifier(request.operator, 'acceptance.operator');
  const actionAliases = {
    add: 'add', 'add-device': 'add', insert: 'add', 'register': 'add',
    remove: 'remove', 'remove-device': 'remove', delete: 'remove', 'return': 'remove',
  };
  requireThat(Object.hasOwn(actionAliases, request.action), 'invalid_choice', '验收调整只能是 add 或 remove');
  const action = actionAliases[request.action];
  const reason = Object.hasOwn(request, 'reason')
    ? text(request.reason, 'acceptance-change.reason', 240)
    : Object.hasOwn(request, 'note') ? text(request.note, 'acceptance-change.note', 240) : null;
  const defaultScope = request.scope ? parseScope(request.scope, 'acceptance-change.scope') : null;
  if (action === 'remove') {
    const target = typeof request.device === 'string' ? request.device
      : request.device && typeof request.device === 'object' && request.device.id ? request.device.id
        : request.deviceId ?? request.terminalId
          ?? (typeof request.terminal === 'string' ? request.terminal : request.terminal?.id ?? null);
    requireThat(target, 'missing_device', '移出调整需要指定设备标识');
    return { id, operator, action, reason, deviceId: identifier(target, 'acceptance-change.device') };
  }
  const rawDevice = request.device && typeof request.device === 'object' ? request.device
    : request.terminal && typeof request.terminal === 'object' ? request.terminal
      : request.device && (typeof request.device === 'string' || typeof request.device === 'number') ? String(request.device)
        : request.terminal && (typeof request.terminal === 'string' || typeof request.terminal === 'number') ? String(request.terminal)
          : null;
  requireThat(rawDevice !== null, 'missing_device', '补入调整需要登记完整设备');
  const device = parseDevice(rawDevice, 'acceptance-change.device', defaultScope);
  return { id, operator, action, reason, device };
}

function loadRound(journal, id, known) {
  const opened = journal.latest('acceptance', id, known);
  requireThat(opened, 'unknown_acceptance', '没有找到验收轮次');
  const changes = journal.events('acceptance-change', id, known);
  const closed = journal.latest('acceptance-close', id, known);
  const roster = new Map(opened.body.planned.map((device) => [device.id, { ...device }]));
  const historicalIds = new Set(opened.body.planned.map((device) => device.id));
  for (const event of changes) {
    historicalIds.add(event.body.deviceId ?? event.body.device?.id);
    if (event.body.action === 'remove') roster.delete(event.body.deviceId);
    else if (event.body.action === 'add' && event.body.device) {
      roster.set(event.body.device.id, { ...event.body.device });
    }
  }
  return { opened, changes, closed, roster, historicalIds };
}

function evaluateDevice(journal, policy, device, instant, known) {
  const base = {
    device: device.id, id: device.id, scope: device.scope,
    label: device.label, role: device.role, borrowed: device.borrowed,
    expectedLeaf: device.expectedLeaf, policy: policy.id, at: iso(instant), knownAt: iso(known),
  };
  const target = binding(policy, device.scope);
  if (!target) {
    return { ...base, status: 'non_compliant', state: 'non_compliant', kind: 'scope_removed',
      reasons: ['scope_not_in_policy'], evidenceIds: [], capturedAt: null, usableUntil: null };
  }
  const records = selectedDeviceEvidence(journal, device.scope, device.id, policy.id, instant, known);
  if (!records.length) {
    return { ...base, status: 'not_collected', state: 'not_collected', kind: 'missing',
      reasons: [], evidenceIds: [], capturedAt: null, usableUntil: null };
  }
  const verdict = evaluateEvidence(target, records, base, instant);
  const status = usable(verdict.kind) ? 'completed' : 'non_compliant';
  return { ...verdict, ...base, status, state: status };
}

function aggregateGroups(devices) {
  const keys = [...new Set(devices.map((device) => scopeKey(device.scope)))];
  return keys.sort().map((key) => {
    const members = devices.filter((device) => scopeKey(device.scope) === key);
    const counts = { completed: 0, non_compliant: 0, not_collected: 0 };
    for (const device of members) counts[device.status]++;
    const state = counts.non_compliant > 0 ? 'non_compliant'
      : counts.not_collected > 0 ? 'not_collected' : 'completed';
    const windows = members.filter((device) => device.usableUntil).map((device) => device.usableUntil).sort();
    const commonUntil = state === 'completed' && windows.length === members.length ? windows[0] : null;
    const starts = members.filter((device) => device.usableFrom).map((device) => device.usableFrom).sort();
    const commonFrom = state === 'completed' && starts.length === members.length ? starts.at(-1) : null;
    return {
      scope: members[0].scope, state, counts, memberCount: members.length,
      deviceIds: members.map((device) => device.id),
      commonFrom, commonUntil,
      commonRemainingMs: commonUntil ? Date.parse(commonUntil) - Date.parse(members[0].at) : null,
      ready: members.every((device) => device.kind === 'safe'),
    };
  });
}

function evaluateRoster(journal, policy, roster, instant, known) {
  const devices = [...roster.values()]
    .sort((left, right) => scopeKey(left.scope).localeCompare(scopeKey(right.scope)) ||
      left.id.localeCompare(right.id))
    .map((device) => evaluateDevice(journal, policy, device, instant, known));
  const groups = aggregateGroups(devices);
  const counts = { completed: 0, non_compliant: 0, not_collected: 0 };
  for (const device of devices) counts[device.status]++;
  const allWindows = devices.filter((device) => device.usableUntil).map((device) => device.usableUntil).sort();
  const commonUntil = devices.length > 0 && devices.every((device) => device.status === 'completed' && device.usableUntil)
    ? allWindows[0] : null;
  const settleable = devices.length > 0 && devices.every((device) => device.status === 'completed' && device.kind === 'safe');
  const blockers = devices
    .filter((device) => !(device.status === 'completed' && device.kind === 'safe'))
    .map((device) => ({
      device: device.id, scope: device.scope, status: device.status, kind: device.kind,
      reasons: device.reasons ?? [],
    }));
  return { devices, groups, counts, commonUntil, settleable, blockers };
}

function compactSnapshot(at, policyId, evaluation) {
  return {
    at: iso(at), policy: policyId, counts: evaluation.counts, commonUntil: evaluation.commonUntil,
    devices: evaluation.devices.map((device) => ({
      id: device.id, scope: device.scope, status: device.status, kind: device.kind,
      reasons: device.reasons ?? [], evidenceIds: device.evidenceIds,
      leaf: device.leaf ?? null, capturedAt: device.capturedAt ?? null, usableUntil: device.usableUntil ?? null,
    })),
    gaps: evaluation.blockers.map((blocker) => ({ ...blocker })),
  };
}

function publicChange(event) {
  return {
    sequence: event.seq, at: iso(event.at), operator: event.body.request.operator,
    action: event.body.action, deviceId: event.body.deviceId ?? event.body.device?.id ?? null,
    reason: event.body.reason ?? null,
    rosterBefore: event.body.rosterBefore, rosterAfter: event.body.rosterAfter,
    snapshot: event.body.snapshot ?? null,
    afterSnapshot: event.body.afterSnapshot ?? null,
  };
}

export function inspectAcceptance(journal, id, instant, known = instant) {
  const { opened, changes, closed, roster } = loadRound(journal, id, known);
  const policy = activePolicy(journal, instant, known);
  const evaluation = evaluateRoster(journal, policy, roster, instant, known);
  const { devices, groups, counts, commonUntil, settleable, blockers } = evaluation;
  return {
    id,
    at: iso(instant),
    knownAt: iso(known),
    policy: policy.id,
    title: opened.body.title ?? null,
    renewal: opened.body.renewal ?? null,
    openedAt: opened.body.openedAt,
    operator: opened.body.request.operator,
    status: closed ? closed.body.outcome.decision : 'open',
    planned: opened.body.planned,
    devices,
    groups,
    counts,
    total: devices.length,
    commonFrom: groups.every((group) => group.commonFrom) ? groups.map((group) => group.commonFrom).sort().at(-1) : null,
    commonUntil,
    commonRemainingMs: commonUntil ? Date.parse(commonUntil) - instant : null,
    settleable,
    clear: settleable,
    blockers,
    changes: changes.map(publicChange),
    closure: closed ? { sequence: closed.seq, at: iso(closed.at), ...closed.body.outcome } : null,
  };
}

export function acceptanceCheck(journal, id, instant, known = instant) {
  const view = inspectAcceptance(journal, id, instant, known);
  return {
    id: view.id, at: view.at, knownAt: view.knownAt, policy: view.policy,
    renewal: view.renewal, status: view.status, clear: view.settleable,
    counts: view.counts, total: view.total, commonUntil: view.commonUntil,
    commonRemainingMs: view.commonRemainingMs, blockers: view.blockers, groups: view.groups,
  };
}

export function openAcceptance(journal, request, at) {
  const parsed = parseOpen(request);
  requireThat(!journal.latest('acceptance', parsed.id), 'acceptance_exists', '验收轮次编号已使用');
  const policy = activePolicy(journal, at, at);
  for (const device of parsed.devices) {
    requireThat(binding(policy, device.scope), 'unknown_scope',
      `设备 ${device.id} 的范围不属于现行政策登记的站点、服务与终端组`);
  }
  if (parsed.renewal) {
    const linked = journal.latest('maintenance', parsed.renewal, at);
    requireThat(linked, 'unknown_maintenance', '关联的换证维护窗口不存在');
  }
  const body = {
    request,
    policy: policy.id,
    openedAt: iso(at),
    title: parsed.title,
    renewal: parsed.renewal,
    planned: parsed.devices,
  };
  const event = journal.append('acceptance', parsed.id, at, body);
  return { sequence: event.seq, ...inspectAcceptance(journal, parsed.id, at, at) };
}

function snapshotRoster(journal, roster, at) {
  const policy = activePolicy(journal, at, at);
  return compactSnapshot(at, policy.id, evaluateRoster(journal, policy, roster, at, at));
}

export function changeAcceptance(journal, request, at) {
  const parsed = parseChange(request);
  const round = journal.latest('acceptance', parsed.id, at);
  requireThat(round, 'unknown_acceptance', '没有找到验收轮次');
  requireThat(!journal.latest('acceptance-close', parsed.id, at), 'acceptance_closed', '验收轮次已办结，不能再调整成员');
  const current = loadRound(journal, parsed.id, at);
  const rosterBeforeMap = new Map([...current.roster.entries()].map(([id, device]) => [id, { ...device }]));
  const rosterBefore = [...rosterBeforeMap.keys()].sort();
  let deviceId;
  let device = null;
  if (parsed.action === 'remove') {
    deviceId = parsed.deviceId;
    requireThat(current.roster.has(deviceId), 'device_not_rostered', '移出的设备不在当前在册名单中');
  } else {
    device = parsed.device;
    deviceId = device.id;
    requireThat(!current.roster.has(deviceId), 'device_exists', '补入设备标识已在当前名单中');
    requireThat(!current.historicalIds.has(deviceId), 'device_reused',
      '补入设备不能沿用本轮已退出设备的标识或结论');
    requireThat(binding(activePolicy(journal, at, at), device.scope), 'unknown_scope',
      `设备 ${device.id} 的范围不属于现行政策`);
  }
  // Before-snapshot keeps the departing member and the gaps as they were at the
  // approved change; after-snapshot records the new approved membership, where
  // a freshly added device is necessarily still uncollected until it is proved.
  const snapshot = snapshotRoster(journal, rosterBeforeMap, at);
  const rosterAfterMap = new Map(rosterBeforeMap);
  if (parsed.action === 'remove') rosterAfterMap.delete(deviceId);
  else rosterAfterMap.set(deviceId, { ...device });
  const rosterAfter = [...rosterAfterMap.keys()].sort();
  const afterSnapshot = snapshotRoster(journal, rosterAfterMap, at);
  const body = {
    request,
    roundSequence: round.seq,
    action: parsed.action,
    deviceId,
    device,
    reason: parsed.reason,
    snapshot,
    afterSnapshot,
    rosterBefore,
    rosterAfter,
  };
  const event = journal.append('acceptance-change', parsed.id, at, body);
  const view = inspectAcceptance(journal, parsed.id, at, at);
  return {
    id: parsed.id, sequence: event.seq, action: parsed.action, deviceId,
    reason: parsed.reason, counts: view.counts, total: view.total,
    roster: view.devices.map((item) => ({ id: item.id, scope: item.scope, role: item.role, status: item.status })),
    snapshot, afterSnapshot,
  };
}

export function closeAcceptance(journal, request, at) {
  record(request, 'acceptance-close', ['id', 'operator', 'decision'], ['reason']);
  const id = identifier(request.id, 'acceptance-close.id');
  const operator = identifier(request.operator, 'acceptance-close.operator');
  requireThat(['complete', 'cancel'].includes(request.decision), 'invalid_choice', '验收结论只能是 complete 或 cancel');
  const round = journal.latest('acceptance', id, at);
  requireThat(round, 'unknown_acceptance', '没有找到验收轮次');
  requireThat(!journal.latest('acceptance-close', id, at), 'acceptance_closed', '验收轮次已办结');
  const view = inspectAcceptance(journal, id, at, at);
  let outcome;
  if (request.decision === 'complete') {
    requireThat(view.settleable, 'acceptance_not_settleable',
      '仍有在册设备未取得本轮安全证据或明确不合规，验收不能结清');
    outcome = {
      id, decision: 'complete', operator, closedAt: iso(at),
      policy: view.policy, renewal: view.renewal,
      counts: view.counts, commonFrom: view.commonFrom, commonUntil: view.commonUntil,
      commonRemainingMs: view.commonRemainingMs,
      devices: view.devices.map((device) => ({
        id: device.id, scope: device.scope, role: device.role,
        status: device.status, kind: device.kind, leaf: device.leaf ?? null,
        evidence: device.evidenceIds, capturedAt: device.capturedAt ?? null,
        usableFrom: device.usableFrom ?? null, usableUntil: device.usableUntil ?? null,
      })),
      changes: view.changes.map((change) => ({ sequence: change.sequence, action: change.action, deviceId: change.deviceId })),
    };
  } else {
    outcome = {
      id, decision: 'cancel', operator, closedAt: iso(at),
      reason: Object.hasOwn(request, 'reason') ? text(request.reason, 'acceptance-close.reason', 240) : null,
      counts: view.counts,
      devices: view.devices.map((device) => ({ id: device.id, status: device.status, kind: device.kind, evidence: device.evidenceIds })),
    };
  }
  const event = journal.append('acceptance-close', id, at, { request, outcome, roundSequence: round.seq });
  return { sequence: event.seq, ...outcome };
}

// Re-exported for the application read route.
export function acceptanceStatus(journal, id, instant, known = instant) {
  return inspectAcceptance(journal, id, instant, known);
}
