import { ContractError, requireThat } from './value.mjs';

const maxBytes = 512 * 1024;
const depthLimit = 40;

class Reader {
  #source;
  #index = 0;

  constructor(source) {
    this.#source = source;
  }

  #space() {
    while (' \t\r\n'.includes(this.#source[this.#index] ?? '@')) this.#index++;
  }

  #take() {
    return this.#source[this.#index++];
  }

  #expect(expected) {
    requireThat(this.#take() === expected, 'invalid_json', `JSON 位置 ${this.#index} 的结构无效`);
  }

  #string() {
    const start = this.#index;
    this.#expect('"');
    while (this.#index < this.#source.length) {
      const token = this.#take();
      if (token === '\\') this.#take();
      else if (token === '"') return JSON.parse(this.#source.slice(start, this.#index));
    }
    throw new ContractError('invalid_json', 'JSON 字符串未结束');
  }

  #object(depth) {
    const value = Object.create(null);
    this.#take();
    this.#space();
    if (this.#source[this.#index] === '}') {
      this.#take();
      return value;
    }
    while (true) {
      this.#space();
      const key = this.#string();
      requireThat(!Object.hasOwn(value, key), 'duplicate_json_key', 'JSON 对象包含重复字段');
      this.#space();
      this.#expect(':');
      value[key] = this.read(depth);
      this.#space();
      const delimiter = this.#take();
      if (delimiter === '}') return value;
      requireThat(delimiter === ',', 'invalid_json', 'JSON 对象缺少字段分隔符');
    }
  }

  #array(depth) {
    const values = [];
    this.#take();
    this.#space();
    if (this.#source[this.#index] === ']') {
      this.#take();
      return values;
    }
    while (true) {
      values.push(this.read(depth));
      this.#space();
      const delimiter = this.#take();
      if (delimiter === ']') return values;
      requireThat(delimiter === ',', 'invalid_json', 'JSON 数组缺少元素分隔符');
    }
  }

  read(depth = 0) {
    requireThat(depth <= depthLimit, 'json_too_deep', 'JSON 嵌套过深');
    this.#space();
    const first = this.#source[this.#index];
    if (first === '{') return this.#object(depth + 1);
    if (first === '[') return this.#array(depth + 1);
    if (first === '"') return this.#string();
    const start = this.#index;
    while (this.#index < this.#source.length && !/[ \t\r\n,\]}]/u.test(this.#source[this.#index])) {
      this.#index++;
    }
    requireThat(start < this.#index, 'invalid_json', 'JSON 缺少值');
    try {
      const value = JSON.parse(this.#source.slice(start, this.#index));
      requireThat(value === null || typeof value === 'boolean' || Number.isFinite(value),
        'invalid_json', 'JSON 值无效');
      return value;
    } catch {
      throw new ContractError('invalid_json', 'JSON 值无效');
    }
  }

  finish() {
    const value = this.read();
    this.#space();
    requireThat(this.#index === this.#source.length, 'invalid_json', 'JSON 后存在额外内容');
    return value;
  }
}

export function parseInput(source) {
  try {
    return new Reader(source).finish();
  } catch (error) {
    if (error instanceof SyntaxError) throw new ContractError('invalid_json', 'JSON 语法无效');
    throw error;
  }
}

export async function readInput(stream) {
  const pieces = [];
  let total = 0;
  for await (const piece of stream) {
    total += piece.length;
    requireThat(total <= maxBytes, 'input_too_large', '一次输入最多 512 KiB');
    pieces.push(piece);
  }
  let decoded;
  try {
    decoded = new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(pieces));
  } catch {
    throw new ContractError('invalid_utf8', '输入必须使用 UTF-8');
  }
  return parseInput(decoded);
}
