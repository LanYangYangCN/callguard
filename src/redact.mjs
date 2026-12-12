/**
 * 脱敏引擎。
 *
 * 两条使用路径：
 *  1) 出站（args）：调用参数里出现的密钥不应该被写进审计日志；
 *  2) 入站（result）：服务端返回的内容里如果带了密钥，也不应该再喂回 Agent 上下文。
 *
 * 替换采用稳定指纹：同一个密钥在不同位置被替换成同一个 token，
 * Agent 仍然能判断"这两处是同一个密钥"，但拿不到明文。
 */

import { createHash } from 'node:crypto';
import { compileRegex } from './matcher.mjs';

/** 内置检测器：覆盖常见凭证格式。 */
export const BUILTIN_DETECTORS = [
  { name: 'private_key', re: '-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----[\\s\\S]+?-----END (?:[A-Z ]+ )?PRIVATE KEY-----' },
  { name: 'anthropic_key', re: 'sk-ant-[A-Za-z0-9_-]{16,}' },
  { name: 'openai_key', re: 'sk-(?:proj-)?[A-Za-z0-9_-]{20,}' },
  { name: 'github_token', re: 'gh[pousr]_[A-Za-z0-9]{20,}' },
  { name: 'github_pat', re: 'github_pat_[A-Za-z0-9_]{20,}' },
  { name: 'aws_access_key', re: 'AKIA[0-9A-Z]{16}' },
  { name: 'google_api_key', re: 'AIza[0-9A-Za-z_-]{35}' },
  { name: 'slack_token', re: 'xox[baprs]-[A-Za-z0-9-]{10,}' },
  { name: 'jwt', re: 'eyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}' },
  { name: 'url_basic_auth', re: '://[^\\s/:@]+:[^\\s/@]+@' },
  { name: 'bearer_token', re: '(?i)\\bbearer\\s+[A-Za-z0-9._~+/=-]{20,}' },
  {
    name: 'assigned_secret',
    // 用 (?<![A-Za-z0-9]) 而不是 \b：\b 在 `_` 与字母之间不成立，
    // 会导致 DATABASE_PASSWORD / AWS_SECRET_ACCESS_KEY 这类最常见的命名漏检。
    re: '(?i)(?<![A-Za-z0-9])(?:api[_-]?key|apikey|secret|password|passwd|token|access[_-]?key|private[_-]?key)\\b\\s*[:=]\\s*["\']?([A-Za-z0-9_\\-./+=]{8,})["\']?',
    group: 1,
  },
];

/** 稳定指纹：同一明文永远得到同一个短哈希。 */
export function fingerprint(value) {
  return createHash('sha256').update(String(value)).digest('hex').slice(0, 8);
}

export function defaultReplacement(name, matched) {
  return `[REDACTED:${name}#${fingerprint(matched)}]`;
}

/**
 * 编译脱敏规则。
 * @param {object} redactPolicy 策略里的 redact 段
 * @param {object} opts { extraValues: [{name, value}] } 额外按明文注册的规则（如已解析出的密钥）
 */
export function compileRedact(redactPolicy = {}, opts = {}) {
  const mode = redactPolicy.mode ?? 'both';
  const rules = [];

  const enabled = new Set(redactPolicy.disabled ?? []);
  for (const d of BUILTIN_DETECTORS) {
    if (enabled.has(d.name)) continue;
    rules.push({
      name: d.name,
      re: compileRegex(d.re),
      group: d.group ?? 0,
      replacement: redactPolicy.replacements?.[d.name] ?? defaultReplacement,
    });
  }

  for (const custom of redactPolicy.patterns ?? []) {
    if (!custom || typeof custom.re !== 'string') continue;
    rules.push({
      name: custom.name ?? 'custom',
      re: compileRegex(custom.re, { flags: custom.flags ?? '' }),
      group: custom.group ?? 0,
      replacement: custom.replacement ?? defaultReplacement,
    });
  }

  // 已知明文（如从环境变量/文件里解析出来的密钥）：按字面量精确匹配
  for (const item of opts.extraValues ?? []) {
    if (!item || typeof item.value !== 'string' || item.value.length < 4) continue;
    rules.push({
      name: item.name ?? 'secret',
      literal: item.value,
      re: compileRegex(escapeRegExp(item.value)),
      group: 0,
      replacement: () => `[REDACTED:${item.name ?? 'secret'}]`,
    });
  }

  return {
    mode,
    rules,
    shouldRedactArgs: mode === 'args' || mode === 'both',
    shouldRedactResult: mode === 'result' || mode === 'both',
    /** 运行时追加一条"按明文精确匹配"的规则（用于已解析出的密钥）。 */
    addLiteral(name, value) {
      if (typeof value !== 'string' || value.length < 4) return;
      rules.push({
        name,
        literal: value,
        re: compileRegex(escapeRegExp(value)),
        group: 0,
        replacement: () => `[REDACTED:${name}]`,
      });
    },
    redactString(text) {
      let out = String(text);
      const hits = [];
      for (const rule of rules) {
        let count = 0;
        out = out.replace(rule.re, (...args) => {
          count += 1;
          const matched = rule.group ? args[rule.group] : args[0];
          const whole = args[0];
          const repl =
            typeof rule.replacement === 'function'
              ? rule.replacement(name0(rule), matched)
              : String(rule.replacement).replaceAll('{{match}}', matched ?? '');
          // group 模式：把命中组替换掉，保留前后文
          if (rule.group && rule.group > 0 && typeof matched === 'string' && whole !== matched) {
            return whole.replace(matched, repl);
          }
          return repl;
        });
        if (count > 0) hits.push({ name: rule.name, count });
      }
      return { text: out, hits };
    },
    redactDeep(value) {
      const hits = [];
      const walk = (v) => {
        if (typeof v === 'string') {
          const r = this.redactString(v);
          if (r.hits.length) hits.push(...r.hits);
          return r.text;
        }
        if (Array.isArray(v)) return v.map(walk);
        if (v && typeof v === 'object') {
          const out = {};
          for (const [k, val] of Object.entries(v)) {
            // 键名本身也可能是密钥名（如 {"api_key": "..."}），值会被 walk 处理
            out[k] = walk(val);
          }
          return out;
        }
        return v;
      };
      const next = walk(value);
      return { value: next, hits };
    },
  };
}

function name0(rule) {
  return rule.name;
}

export function escapeRegExp(s) {
  return String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/** 汇总命中次数（同名合并）。 */
export function summarizeHits(hits) {
  const map = new Map();
  for (const h of hits) map.set(h.name, (map.get(h.name) ?? 0) + h.count);
  return [...map.entries()].map(([name, count]) => ({ name, count }));
}
