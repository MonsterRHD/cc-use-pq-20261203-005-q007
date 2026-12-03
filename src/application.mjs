import { identifier, number, record, requireThat, utc } from './contracts/value.mjs';
import { Journal } from './store/journal.mjs';
import { parseScope } from './observations/receipt.mjs';
import { registerObservation, showObservation } from './observations/inbox.mjs';
import { certificateUse } from './operations/certificate-use.mjs';
import { auditPage, replayAudit } from './operations/audit.mjs';
import { findingStatus, openFinding, resolveFinding } from './operations/findings.mjs';
import { bookMaintenance, closeMaintenance, inspectMaintenance, maintenanceStatus } from './operations/maintenance.mjs';
import { activePolicy, initializePolicy, previousPolicy, proposePolicy, resolvePolicy, showProposal } from './operations/policy-review.mjs';
import { evaluate, fleet } from './operations/readiness.mjs';
import { timeline } from './operations/timeline.mjs';

export const commands = {
  initialize: '登记初始政策',
  ingest: '验证并登记一份签署的终端观察',
  observation: '核对单份观察的原判定',
  readiness: '查询终端组的现行或历史证据',
  fleet: '查看站点各组的结果及最早维护期限',
  'certificate-use': '核对一个证书摘要在各终端组的出现场景',
  timeline: '还原当时已知信息产生的状态区间',
  'policy-propose': '预览新政策对各终端组的影响',
  'policy-resolve': '审核一份政策提案',
  proposal: '查询提案记录及审核结果',
  'maintenance-check': '预检计划内各组的维护条件',
  'maintenance-book': '登记符合条件的集体维护窗口',
  'maintenance-close': '确认各组已更换或取消维护',
  maintenance: '查询窗口及尚未确认的组',
  'finding-open': '记录一次需要明确处置的异常',
  'finding-resolve': '确认异常已恢复或办结',
  finding: '定位异常依据和办理历史',
  audit: '分页查看审计摘要',
  verify: '验证历史完整性并在内存重放',
};

function identifierRequest(raw, label) {
  record(raw, label, ['id']);
  return identifier(raw.id, label + '.id');
}

function timeField(raw, key, fallback) {
  return Object.hasOwn(raw, key) ? utc(raw[key], key) : fallback;
}

function viewTime(raw, at) {
  const reference = timeField(raw, 'reference', at);
  const known = timeField(raw, 'knownAt', Math.min(reference, at));
  requireThat(reference <= at && known <= at, 'future_query', '查询时间不能晚于办理时刻');
  return { reference, known };
}

export class TerminalTrust {
  #journal;

  constructor(path) {
    this.#journal = new Journal(path);
  }

  close() {
    this.#journal.close();
  }

  page(cursor, limit) {
    return this.#journal.page(cursor, limit);
  }

  write(command, body, at) {
    const journal = this.#journal;
    return journal.atomic(() => {
      switch (command) {
        case 'initialize':
          return initializePolicy(journal, body, at);
        case 'ingest':
          return registerObservation(journal, (instant, known) => activePolicy(journal, instant, known), body, at);
        case 'policy-propose':
          return proposePolicy(journal, body, at);
        case 'policy-resolve':
          return resolvePolicy(journal, body, at);
        case 'maintenance-book':
          return bookMaintenance(journal, body, at);
        case 'maintenance-close':
          return closeMaintenance(journal, body, at);
        case 'finding-open':
          return openFinding(journal, body, at);
        case 'finding-resolve':
          return resolveFinding(journal, body, at);
        default:
          throw new Error('未知写入操作');
      }
    });
  }

  #read(command, raw, at) {
    const journal = this.#journal;
    switch (command) {
      case 'observation':
        return showObservation(journal, identifierRequest(raw, 'observation'));
      case 'proposal':
        return showProposal(journal, identifierRequest(raw, 'proposal'));
      case 'finding':
        return findingStatus(journal, identifierRequest(raw, 'finding'), at);
      case 'maintenance':
        return maintenanceStatus(journal, identifierRequest(raw, 'maintenance'), at);
      case 'maintenance-check':
        return inspectMaintenance(journal, raw, at);
      case 'timeline': {
        const result = timeline(journal, raw);
        requireThat(utc(raw.end) <= at, 'future_query', '时间线不能延伸到未来');
        return result;
      }
      case 'readiness': {
        record(raw, 'readiness', ['scope'], ['reference', 'knownAt']);
        const scope = parseScope(raw.scope);
        const { reference, known } = viewTime(raw, at);
        const policy = activePolicy(journal, reference, known);
        const former = previousPolicy(journal, policy, known);
        return evaluate(journal, policy, scope, reference, known, { previousPolicy: former });
      }
      case 'fleet': {
        record(raw, 'fleet', [], ['reference', 'knownAt', 'site', 'service', 'profile']);
        const filters = {};
        for (const key of ['site', 'service', 'profile']) {
          if (Object.hasOwn(raw, key)) filters[key] = identifier(raw[key], key);
        }
        const { reference, known } = viewTime(raw, at);
        const policy = activePolicy(journal, reference, known);
        return fleet(journal, policy, previousPolicy(journal, policy, known), reference, known, filters);
      }
      case 'certificate-use': {
        record(raw, 'certificate-use', ['certificate'], ['reference', 'knownAt', 'site', 'service', 'profile']);
        const { reference, known } = viewTime(raw, at);
        const policy = activePolicy(journal, reference, known);
        const former = previousPolicy(journal, policy, known);
        return certificateUse(journal, policy, former, raw, reference, known);
      }
      case 'audit':
        return auditPage(journal, raw);
      case 'verify': {
        record(raw, 'verify', [], ['anchor']);
        const projection = new TerminalTrust(':memory:');
        try {
          return replayAudit(journal, raw.anchor, projection);
        } finally {
          projection.close();
        }
      }
      default:
        throw new Error('未知读取操作');
    }
  }

  execute(command, raw, at) {
    number(at, 'operation time', Date.UTC(2000, 0, 1), Date.UTC(2099, 11, 31, 23, 59, 59, 999));
    requireThat(Object.hasOwn(commands, command), 'unknown_command', '未知命令');
    if ([
      'initialize', 'ingest', 'policy-propose', 'policy-resolve', 'maintenance-book',
      'maintenance-close', 'finding-open', 'finding-resolve',
    ].includes(command)) return this.write(command, raw, at);
    return this.#journal.snapshot(() => this.#read(command, raw, at));
  }
}
