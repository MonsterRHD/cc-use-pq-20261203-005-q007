import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { anchors, keyId, observation, policy, reply, scopes, signer, time } from './lab.mjs';

// q007 现场验收脚本：在项目内的本地 SQLite 中实际登记一轮逐台换证验收，
// 交错使用通过设备、问题设备、重报、借出设备移出与补入，最后核对换证结清。
// 全部来件均为本机合成签名材料，不访问网络。

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, '..');
const bin = join(root, 'bin', 'trust.mjs');
const dataDir = join(root, 'data');
const database = join(dataDir, 'q007-device-acceptance.sqlite');
const reportPath = join(dataDir, 'q007-device-acceptance-report.json');

mkdirSync(dataDir, { recursive: true });
for (const suffix of ['', '-wal', '-shm']) rmSync(database + suffix, { force: true });

const west = signer();
const east = signer();
const transcript = [];

function call(command, request, minute, step) {
  const run = spawnSync(process.execPath, ['--disable-warning=ExperimentalWarning', bin,
    '--db', database, '--at', time(minute), command],
  { input: JSON.stringify(request), encoding: 'utf8', cwd: root, timeout: 10_000 });
  if (run.status !== 0) throw new Error(`${command}@${minute} 失败: ${run.stderr || run.error}`);
  const response = JSON.parse(run.stdout);
  transcript.push({ step: step ?? command, minute, command, response });
  return response;
}

function renewed(tag = 'renewed-q007') {
  return reply(tag);
}

function oldSiteHandshake(tag) {
  // 刚借来的设备仍保留原赶集点设置：旧信任锚 + 原站点证书名称。
  const handshake = reply(tag, { anchor: anchors.legacy, tlsVersion: 'TLSv1.2' });
  handshake.chain[0].names = ['slots.old-market.example'];
  return handshake;
}

function deviceObservation(id, capture, device, buildReply = renewed) {
  return observation(id, capture, { device, reply: buildReply() });
}

const currentScope = scopes.current;
const renewedLeaf = keyId('renewed-q007');

try {
  // 0. 初始政策（两个采集方、west/east 站点、current/older 终端组）。
  call('initialize', policy(west, east), 0, '初始化登记政策');

  // 1. 既有“非逐台”终端组保留原口径：older 组的组级观察。
  call('ingest', west.envelope(observation('legacy-baseline', 2, {
    scope: scopes.older,
    reply: reply('legacy-leaf', { anchor: anchors.legacy, tlsVersion: 'TLSv1.2' }),
  })), 2, '登记 older 组组级基线');
  call('ingest', west.envelope(observation('group-baseline', 4)), 4, '登记 current 组组级基线');

  // 2. 换证维护窗口（既有集体换证流程），预期叶证书为新一轮 renewed-q007。
  const window = call('maintenance-book', {
    id: 'renewal-q007', operator: 'planner', start: time(10), end: time(40),
    targets: [{ scope: currentScope, expectedLeaf: renewedLeaf }],
  }, 5, '预约换证窗口 renewal-q007');
  assert.equal(window.clear, true);

  // 3. 登记本轮逐台验收的在册设备：两台固定终端 + 两台临时借用机，同属 current 组。
  const opened = call('acceptance-open', {
    id: 'acc-q007', operator: 'inspector', renewal: 'renewal-q007',
    title: '赶集点 q007 换证逐台现场验收',
    devices: [
      { id: 'term-a1', scope: currentScope, label: '固定终端 A1' },
      { id: 'term-a2', scope: currentScope, label: '固定终端 A2' },
      { id: 'loan-b1', scope: currentScope, role: 'borrowed', label: '借用机 B1（疑似保留原站设置）' },
      { id: 'loan-b2', scope: currentScope, role: 'borrowed', label: '借用机 B2' },
    ],
  }, 8, '登记验收轮次与 4 台在册设备');
  assert.deepEqual(opened.counts, { completed: 0, non_compliant: 0, not_collected: 4 });

  // 4. 交错来件：两台固定机通过；借用机 B1 报出原站设置（明确不合规）；B2 尚未采集。
  call('ingest', west.envelope(deviceObservation('dev-a1-pass', 11, 'term-a1')), 11, 'A1 通过证据');
  call('ingest', west.envelope(deviceObservation('dev-a2-pass', 12, 'term-a2')), 12, 'A2 通过证据');
  call('ingest', west.envelope(deviceObservation('dev-b1-oldsite', 13, 'loan-b1', () => oldSiteHandshake('loan-b1-original'))),
    13, 'B1 原站设置问题证据');

  const firstView = call('acceptance', { id: 'acc-q007' }, 15, '首轮逐台状态');
  assert.deepEqual(firstView.counts, { completed: 2, non_compliant: 1, not_collected: 1 });
  const b1 = firstView.devices.find((d) => d.id === 'loan-b1');
  assert.equal(b1.status, 'non_compliant');
  assert.deepEqual(b1.reasons, ['anchor_not_allowed', 'identity_mismatch']);
  assert.equal(firstView.settleable, false);

  // 5. A1 在同组内重报（更新自己的证据）；旧的组级口径会被这台较新通过报告掩盖 B1。
  call('ingest', west.envelope(deviceObservation('dev-a1-rereport', 16, 'term-a1')), 16, 'A1 重报仅更新自身');
  const legacyGroupView = call('readiness', { scope: currentScope }, 17, '旧组级口径对照');
  assert.equal(legacyGroupView.kind, 'safe'); // 最新一条是 A1 的通过报告
  const maskedView = call('acceptance', { id: 'acc-q007' }, 17, '逐台口径不被掩盖');
  assert.deepEqual(maskedView.devices.find((d) => d.id === 'term-a1').evidenceIds, ['dev-a1-rereport']);
  assert.deepEqual(maskedView.devices.find((d) => d.id === 'term-a2').evidenceIds, ['dev-a2-pass']);
  assert.deepEqual(maskedView.devices.find((d) => d.id === 'loan-b1').evidenceIds, ['dev-b1-oldsite']);
  assert.equal(maskedView.settleable, false);
  const preCloseCheck = call('acceptance-check', { id: 'acc-q007' }, 17, '结清预检（应不通过）');
  assert.equal(preCloseCheck.clear, false);
  assert.deepEqual(preCloseCheck.blockers.map((b) => b.device), ['loan-b1', 'loan-b2']);

  // 6. 中途正式移出问题借用机 B1（已批准变化）：留存当时成员与缺口快照。
  const removed = call('acceptance-change', {
    id: 'acc-q007', operator: 'ops-lead', action: 'remove', device: 'loan-b1',
    reason: 'B1 保留原站信任根与名称设置，现场无法整改，已正式退回借出方',
  }, 20, '正式移出借用机 B1');
  assert.deepEqual(removed.snapshot.gaps.map((g) => g.device).sort(), ['loan-b1', 'loan-b2']);
  assert.equal(removed.snapshot.gaps.find((g) => g.device === 'loan-b1').kind, 'blocked');
  assert.deepEqual(removed.roster.map((d) => d.id).sort(), ['loan-b2', 'term-a1', 'term-a2']);

  // 7. 补入新借用机 C1：它没有任何取证，不能沿用 B1 的结论或标识。
  const added = call('acceptance-change', {
    id: 'acc-q007', operator: 'ops-lead', action: 'add',
    device: { id: 'loan-c1', scope: currentScope, role: 'borrowed', label: '补入借用机 C1（新根配置）', expectedLeaf: renewedLeaf },
    reason: 'B1 退回后补入一台已完成新根配置的备用机，需现场重新取证',
  }, 22, '补入借用机 C1');
  assert.deepEqual(added.counts, { completed: 2, non_compliant: 0, not_collected: 2 });
  assert.deepEqual(added.afterSnapshot.gaps.map((g) => g.device).sort(), ['loan-b2', 'loan-c1']);

  // 8. 补入设备与原未采集设备分别真正取证。
  call('ingest', west.envelope(deviceObservation('dev-c1-pass', 24, 'loan-c1')), 24, 'C1 独立取证通过');
  call('ingest', west.envelope(deviceObservation('dev-b2-pass', 26, 'loan-b2')), 26, 'B2 补采通过');

  // 9. 全部当前在册设备完成；组的共同安全期限取各设备证据窗口的交集（最早到期者）。
  const finalView = call('acceptance', { id: 'acc-q007' }, 30, '调整后逐台状态');
  assert.deepEqual(finalView.counts, { completed: 4, non_compliant: 0, not_collected: 0 });
  assert.equal(finalView.commonUntil, time(192)); // A2 采集于 12 分，证据窗口 180 分钟
  assert.equal(finalView.groups[0].commonUntil, time(192));
  assert.equal(finalView.settleable, true);
  const readyCheck = call('acceptance-check', { id: 'acc-q007' }, 31, '结清预检（应通过）');
  assert.equal(readyCheck.clear, true);

  // 10. 结清逐台验收：结论依据逐台证据固化；原始计划与两次调整仍可复查。
  const closed = call('acceptance-close', {
    id: 'acc-q007', operator: 'supervisor', decision: 'complete',
  }, 32, '确认逐台验收 complete');
  assert.equal(closed.decision, 'complete');
  assert.deepEqual(closed.devices.map((d) => [d.id, d.evidence, d.leaf]), [
    ['loan-b2', ['dev-b2-pass'], renewedLeaf],
    ['loan-c1', ['dev-c1-pass'], renewedLeaf],
    ['term-a1', ['dev-a1-rereport'], renewedLeaf],
    ['term-a2', ['dev-a2-pass'], renewedLeaf],
  ]);
  assert.deepEqual(closed.changes.map((c) => [c.action, c.deviceId]), [
    ['remove', 'loan-b1'], ['add', 'loan-c1'],
  ]);

  const archived = call('acceptance', { id: 'acc-q007' }, 33, '复查原始计划与调整历史');
  assert.equal(archived.status, 'complete');
  assert.deepEqual(archived.planned.map((d) => d.id), ['term-a1', 'term-a2', 'loan-b1', 'loan-b2']);
  assert.equal(archived.changes[0].snapshot.devices.length, 4);
  assert.equal(archived.changes[0].snapshot.devices.find((d) => d.id === 'loan-b1').status, 'non_compliant');
  assert.equal(archived.changes[1].afterSnapshot.devices.length, 4);

  // 11. 既有换证维护窗口按原组级口径核对结清（其最新组证据恰为 B2 的新证书观察）。
  const renewalClosed = call('maintenance-close', {
    id: 'renewal-q007', operator: 'reviewer', decision: 'complete',
  }, 33, '核对换证窗口 renewal-q007 结清');
  assert.equal(renewalClosed.decision, 'complete');
  assert.deepEqual(renewalClosed.targets[0].evidence, ['dev-b2-pass']);
  const renewalStatus = call('maintenance', { id: 'renewal-q007' }, 34, '换证窗口状态');
  assert.equal(renewalStatus.status, 'complete');

  // 12. 审计链完整性与内存重放（新验收事件同样可重放）。
  const verified = call('verify', {}, 34, '审计完整性与重放');
  assert.equal(verified.sequence, 15);
  const audit = call('audit', { limit: 200 }, 34, '审计分页');
  const acceptanceKinds = audit.items.filter((i) => i.kind.startsWith('acceptance')).map((i) => i.kind);
  assert.deepEqual(acceptanceKinds, ['acceptance', 'acceptance-change', 'acceptance-change', 'acceptance-close']);

  const report = {
    generatedAt: new Date().toISOString(),
    database,
    summary: {
      round: 'acc-q007',
      renewal: 'renewal-q007',
      plannedMembers: archived.planned.map((d) => d.id),
      currentMembers: closed.devices.map((d) => d.id),
      removed: ['loan-b1'],
      added: ['loan-c1'],
      deviceCounts: finalView.counts,
      commonUntil: finalView.commonUntil,
      acceptanceSettled: closed.decision === 'complete',
      renewalClosed: renewalClosed.decision === 'complete',
      auditSequence: verified.sequence,
    },
    keyResponses: transcript.map((item) => ({
      step: item.step, minute: item.minute, command: item.command,
      ...(item.command === 'acceptance' || item.command === 'acceptance-check'
        ? { counts: item.response.counts, clear: item.response.clear ?? item.response.settleable,
            commonUntil: item.response.commonUntil, blockers: item.response.blockers ?? undefined,
            status: item.response.status }
        : item.command === 'acceptance-open'
          ? { sequence: item.response.sequence, counts: item.response.counts }
          : item.command === 'acceptance-change'
            ? { sequence: item.response.sequence, action: item.response.action, deviceId: item.response.deviceId,
                counts: item.response.counts, snapshotGaps: item.response.snapshot.gaps.map((g) => g.device) }
            : item.command === 'acceptance-close'
              ? { sequence: item.response.sequence, decision: item.response.decision }
              : item.command === 'maintenance-close'
                ? { decision: item.response.decision, targets: item.response.targets }
                : item.command === 'verify'
                  ? { sequence: item.response.sequence }
                  : { ok: true }),
    })),
  };
  writeFileSync(reportPath, JSON.stringify(report, null, 2) + '\n', 'utf8');

  console.log(JSON.stringify(report.summary, null, 2));
  console.log(`\n完整登记库: ${database}`);
  console.log(`场景报告: ${reportPath}`);
} finally {
  // 数据库按要求保留在项目 data/ 目录，供后续 CLI 复查。
}
