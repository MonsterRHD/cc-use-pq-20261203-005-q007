import { createHash } from 'node:crypto';

export class ContractError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

export function requireThat(condition, code, description) {
  if (!condition) throw new ContractError(code, description);
}

export function record(value, field, required, optional = []) {
  requireThat(value !== null && typeof value === 'object' && !Array.isArray(value),
    'invalid_record', `${field} 必须是对象`);
  for (const key of required) {
    requireThat(Object.hasOwn(value, key), 'missing_field', `${field} 缺少 ${key}`);
  }
  for (const key of Object.keys(value)) {
    requireThat(required.includes(key) || optional.includes(key), 'unexpected_field', `${field} 不支持 ${key}`);
  }
  return value;
}

export function text(value, field, max = 160) {
  requireThat(typeof value === 'string' && value.length > 0 && value.length <= max &&
    value === value.trim() && !/[\u0000-\u001f\u007f]/u.test(value), 'invalid_text', `${field} 文本无效`);
  return value;
}

export function identifier(value, field = 'id') {
  requireThat(typeof value === 'string' && /^[a-z][a-z0-9-]{0,63}$/.test(value),
    'invalid_identifier', `${field} 标识无效`);
  requireThat(!['constructor', 'prototype'].includes(value), 'invalid_identifier', `${field} 标识已保留`);
  return value;
}

export function digestValue(value, field = 'digest') {
  requireThat(typeof value === 'string' && /^[a-f0-9]{64}$/.test(value), 'invalid_digest', `${field} 摘要无效`);
  return value;
}

export function number(value, field, min, max) {
  requireThat(Number.isSafeInteger(value) && value >= min && value <= max,
    'invalid_number', `${field} 必须是 ${min} 至 ${max} 的整数`);
  return value;
}

export function flag(value, field) {
  requireThat(typeof value === 'boolean', 'invalid_flag', `${field} 必须是布尔值`);
  return value;
}

export function select(value, choices, field) {
  requireThat(choices.includes(value), 'invalid_choice', `${field} 不在允许值中`);
  return value;
}

export function utc(value, field = 'time') {
  requireThat(typeof value === 'string' && /^20\d\d-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(value),
    'invalid_time', `${field} 使用带毫秒的 UTC 时间`);
  const time = Date.parse(value);
  requireThat(Number.isFinite(time) && new Date(time).toISOString() === value, 'invalid_time', `${field} 时间无效`);
  return time;
}

export function iso(timestamp) {
  return new Date(timestamp).toISOString();
}

export function list(value, label, parse, { min = 1, max = 64, key = (item) => item } = {}) {
  requireThat(Array.isArray(value) && value.length >= min && value.length <= max,
    'invalid_list', `${label} 数量超出 ${min} 至 ${max}`);
  const parsed = value.map((item, index) => parse(item, `${label}[${index}]`));
  const keys = new Set(parsed.map(key));
  requireThat(keys.size === parsed.length, 'duplicate_value', `${label} 有重复内容`);
  return parsed;
}

export function dnsName(value, field, { wildcard = false } = {}) {
  const input = text(value, field, 253);
  const hostname = wildcard && input.startsWith('*.') ? input.slice(2) : input;
  const levels = hostname.split('.');
  requireThat(levels.length >= 2 && levels.every((part) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(part))
    && /[a-z]/.test(levels.at(-1)), 'invalid_dns_name', `${field} 需要小写 DNS 域名`);
  return input;
}

export function canonical(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  return '{' + Object.keys(value).sort().map((key) => JSON.stringify(key) + ':' + canonical(value[key])).join(',') + '}';
}

export function sha256(value) {
  return createHash('sha256').update(value).digest('hex');
}

export function fingerprint(value) {
  return sha256(canonical(value));
}

export function base64url(value, field, bytes) {
  requireThat(typeof value === 'string' && /^[A-Za-z0-9_-]+$/.test(value) && value.length <= 1024,
    'invalid_encoding', `${field} 编码无效`);
  const decoded = Buffer.from(value, 'base64url');
  requireThat(decoded.toString('base64url') === value && (!bytes || decoded.length === bytes),
    'invalid_encoding', `${field} 长度或编码无效`);
  return decoded;
}

export const minute = 60_000;
export const day = 24 * 60 * minute;
