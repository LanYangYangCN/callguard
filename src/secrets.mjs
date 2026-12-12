/**
 * 密钥引用解析。
 *
 * Agent 侧永远只看到占位符 `{{secret:NAME}}`；
 * 网关在把请求转发给 MCP Server 之前才把真实值注入进去，
 * 并且立刻把这个真实值注册进脱敏规则，保证它不会出现在返回内容或审计日志里。
 *
 * 来源支持三种：
 *   { "env": "OPENAI_API_KEY" }     从环境变量读
 *   { "file": "/path/to/secret" }   从文件读（自动去掉结尾换行）
 *   { "literal": "xxx" }            直接写在策略里（不推荐）
 */

import fs from 'node:fs';
import path from 'node:path';

export class SecretError extends Error {
  constructor(message) {
    super(message);
    this.name = 'SecretError';
  }
}

const PLACEHOLDER = /\{\{\s*secret:([A-Za-z0-9_.-]+)\s*\}\}/g;

/** 扫描任意结构里出现的 secret 占位符，返回占位符名列表。 */
export function findPlaceholders(value, acc = new Set()) {
  if (typeof value === 'string') {
    for (const m of value.matchAll(PLACEHOLDER)) acc.add(m[1]);
  } else if (Array.isArray(value)) {
    for (const item of value) findPlaceholders(item, acc);
  } else if (value && typeof value === 'object') {
    for (const item of Object.values(value)) findPlaceholders(item, acc);
  }
  return [...acc];
}

/** 读取单个密钥来源的明文。 */
export function resolveSecret(name, spec, { baseDir = process.cwd() } = {}) {
  if (!spec || typeof spec !== 'object') {
    throw new SecretError(`secret "${name}" 缺少来源定义（env/file/literal）`);
  }
  if (typeof spec.env === 'string') {
    const v = process.env[spec.env];
    if (v === undefined) throw new SecretError(`secret "${name}" 引用的环境变量 ${spec.env} 不存在`);
    return v;
  }
  if (typeof spec.file === 'string') {
    const file = path.resolve(baseDir, spec.file);
    let raw;
    try {
      raw = fs.readFileSync(file, 'utf8');
    } catch (err) {
      throw new SecretError(`secret "${name}" 读取文件 ${file} 失败: ${err.message}`);
    }
    return raw.replace(/\r?\n$/, '');
  }
  if (typeof spec.literal === 'string') return spec.literal;
  throw new SecretError(`secret "${name}" 缺少可用的来源（env/file/literal）`);
}

/**
 * 把结构里的占位符替换成真实密钥。
 * @returns {{value: any, resolved: Array<{name, value}>}}
 */
export function injectSecrets(value, secrets, { baseDir = process.cwd() } = {}) {
  const resolved = [];
  const cache = new Map();

  const get = (name) => {
    if (!cache.has(name)) {
      const v = resolveSecret(name, secrets[name], { baseDir });
      cache.set(name, v);
      resolved.push({ name, value: v });
    }
    return cache.get(name);
  };

  const walk = (v) => {
    if (typeof v === 'string') {
      return v.replace(PLACEHOLDER, (whole, name) => {
        if (!secrets || !(name in secrets)) return whole;
        return get(name);
      });
    }
    if (Array.isArray(v)) return v.map(walk);
    if (v && typeof v === 'object') {
      const out = {};
      for (const [k, val] of Object.entries(v)) out[k] = walk(val);
      return out;
    }
    return v;
  };

  return { value: walk(value), resolved };
}
