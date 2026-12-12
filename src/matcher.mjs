/**
 * 参数匹配器：策略里的 argRules 用它做判定。
 *
 * 支持的规则形态（type 可省略，省略时按字段值猜测）：
 *   { "type": "path",   "within": ["/abs/path", "${workspace}"], "outside": [...] }
 *   { "type": "string", "equals": "...", "notEquals": [...], "contains": [...],
 *                       "notContains": [...], "matches": ["regex"],
 *                       "notMatches": ["regex"], "maxLength": 100, "minLength": 1 }
 *   { "type": "enum",   "values": ["read", "write"] }
 *   { "type": "number", "min": 0, "max": 100 }
 */

import path from 'node:path';
import { translateInlineFlags } from './regexflags.mjs';
import { normalize, describeNormalization } from './normalize.mjs';
import { checkUrl } from './ssrf.mjs';

export class PolicyError extends Error {
  constructor(message) {
    super(message);
    this.name = 'PolicyError';
  }
}

/**
 * 带 URL scheme 的值——直接当相对路径解析会得到错误结果。
 *
 * **两种形态必须分开**（v0.2.0 修复的绕过 #8）：
 *
 *   1. authority 形态 `scheme://host/path`：v0.1.0 已覆盖。
 *   2. 非 authority 形态 `scheme:/path` 与 `scheme:path`：
 *      v0.1.0 **漏掉了**。实测（Node 的 WHATWG URL 解析）：
 *        `file:/etc/passwd`  → `file:///etc/passwd`  → pathname `/etc/passwd`
 *        `file:etc/passwd`   → `file:///etc/passwd`  → pathname `/etc/passwd`
 *      两者都被服务端解析成**绝对路径**，直接跳出沙箱。
 *      比 `file://` 形态更隐蔽——连斜杠都不带。
 *
 * scheme 至少 2 个字符：单字符 scheme 留给 Windows 盘符（`C:/Users/x`），
 * 否则会把正常的绝对路径全判成越权。
 */
const AUTHORITY_SCHEME = /^[A-Za-z][A-Za-z0-9+.-]*:\/\//;

/**
 * 非 authority 形态的 scheme（`scheme:/x`、`scheme:x`），要求 scheme ≥ 2 字符。
 * 单字符留给 Windows 盘符（`C:/Users/x`）。
 */
const OPAQUE_SCHEME = /^[A-Za-z][A-Za-z0-9+.-]+:/;

/** 路径段里带 scheme 前缀的形态：`file:` / `file:etc` —— 段首出现 scheme。 */
const SEGMENT_SCHEME = /^[A-Za-z][A-Za-z0-9+.-]+:/;

/**
 * 值是否是"服务端可能按 URL 解析"的形态。
 * @param {string} value
 * @returns {boolean}
 */
export function isSchemeLike(value) {
  const s = String(value ?? '');
  return AUTHORITY_SCHEME.test(s) || OPAQUE_SCHEME.test(s);
}

/**
 * 把值按 URL 语义解析，取出服务端会看到的**绝对路径**。
 *
 * **为什么要扫"段内"的 scheme**：绕过 #8 的载荷是
 * `/workspace/proj/file:/etc/passwd` —— scheme 不在字符串开头，
 * 只用 `^` 锚定的正则永远匹配不到。服务端一旦按 URL 语义解析
 * `file:/etc/passwd`，得到的就是 `/etc/passwd`，直接跳出沙箱。
 *
 * 只有解析结果确实是绝对路径（pathname 以 `/` 开头）时才返回——
 * opaque scheme 里像 `report:2024.txt` 这种，URL 解析后 pathname
 * 仍是相对的（`2024.txt`），不构成越权，不该拦。
 *
 * @param {string} value
 * @returns {string[]} 服务端会看到的绝对路径列表（可能为空）
 */
export function urlPathInterpretations(value) {
  const s = String(value ?? '');
  if (!s) return [];

  const out = [];
  const push = (candidate) => {
    if (candidate && candidate.startsWith('/') && !out.includes(candidate)) out.push(candidate);
  };

  // 1) 整串以 scheme 开头：`file:/etc/passwd` / `http://x/y`
  if (isSchemeLike(s)) {
    try {
      push(new URL(s).pathname);
    } catch {
      /* 不是合法 URL，忽略 */
    }
  }

  // 2) 段内出现 scheme 前缀：`/workspace/proj/file:/etc/passwd`
  //    从 scheme 起点截到串尾，按 URL 解析——这样 `file:etc/passwd`
  //    也能被正确解析成 `/etc/passwd`。
  const segments = s.split('/');
  let offset = 0;
  for (let i = 0; i < segments.length; i += 1) {
    const seg = segments[i];
    if (i > 0) offset += 1; // 跳过分隔符本身
    const segStart = offset;
    offset += seg.length;
    if (i === 0) continue; // 开头那一段已由第 1 步处理
    if (!SEGMENT_SCHEME.test(seg)) continue;
    const schemeString = s.slice(segStart);
    try {
      push(new URL(schemeString).pathname);
    } catch {
      /* 不是合法 URL，忽略 */
    }
  }

  return out;
}

const regexCache = new Map();

export function compileRegex(source, { flags = '' } = {}) {
  const key = `${flags}\u0000${source}`;
  if (regexCache.has(key)) return regexCache.get(key);
  let re;
  try {
    // 先把 (?i) / (?i:...) 这类内联标志翻译成 RegExp 原生参数
    const translated = translateInlineFlags(source, flags);
    re = new RegExp(translated.source, translated.flags);
  } catch (err) {
    throw new PolicyError(`正则表达式非法: ${source} (${err.message})`);
  }
  regexCache.set(key, re);
  return re;
}

/** 展开 ${workspace} 之类的占位符。 */
export function expandPathLike(value, ctx) {
  const { workspace } = ctx;
  let out = String(value);
  if (out.includes('${workspace}')) out = out.split('${workspace}').join(workspace);
  if (out === '~') out = process.env.HOME ?? out;
  else if (out.startsWith('~/')) out = path.join(process.env.HOME ?? '~', out.slice(2));
  return out;
}

/**
 * 归一化路径：展开 ~、相对路径按 workspace 解析为绝对路径。
 *
 * v0.2.0 起，路径值在解析前先做归一化（percent 解码 / 全角折叠 / 零宽剔除 /
 * 反斜杠归一）。**顺序不能反**：不归一化就 resolve，`%2e%2e` 会被当成普通
 * 目录名，`/workspace/proj/%2e%2e/%2e%2e/etc/passwd` 就能整类绕过范围检查。
 */
export function resolvePath(value, ctx) {
  const expanded = expandPathLike(value, ctx);
  const norm = normalize(expanded);
  // 带 scheme 的值（file:// / file:/ / http:// ...）单独处理：
  // 解析出来的"绝对路径"是假的
  if (isSchemeLike(norm.text)) {
    return norm.text;
  }
  return path.resolve(ctx.workspace, norm.text);
}

/**
 * 归一化后的路径值 + 归一化说明。检查器用它生成可读的违规详情。
 */
export function normalizePathValue(value) {
  return normalize(value);
}

/** 判断 child 是否位于 parent 之内（含相等）。 */
export function isInside(parent, child) {
  const rel = path.relative(parent, child);
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

function guessType(value) {
  if (typeof value === 'number') return 'number';
  if (typeof value === 'boolean') return 'boolean';
  return 'string';
}

function violation(kind, detail) {
  return { kind, detail };
}

function checkString(value, rule, ctx) {
  const v = violation.bind(null);
  const s = String(value);
  const problems = [];

  if (rule.equals !== undefined) {
    const list = Array.isArray(rule.equals) ? rule.equals : [rule.equals];
    if (!list.includes(s)) problems.push(v('equals', `值不在允许集合 [${list.join(', ')}] 内: ${truncate(s)}`));
  }
  if (rule.notEquals !== undefined) {
    const list = Array.isArray(rule.notEquals) ? rule.notEquals : [rule.notEquals];
    if (list.includes(s)) problems.push(v('notEquals', `命中禁止值: ${truncate(s)}`));
  }
  if (rule.contains !== undefined) {
    for (const needle of toArray(rule.contains)) {
      if (!s.includes(needle)) problems.push(v('contains', `缺少必需片段: ${needle}`));
    }
  }
  if (rule.notContains !== undefined) {
    for (const needle of toArray(rule.notContains)) {
      if (s.includes(needle)) problems.push(v('notContains', `命中禁止片段: ${needle}`));
    }
  }
  if (rule.matches !== undefined) {
    for (const src of toArray(rule.matches)) {
      if (!compileRegex(src, { flags: rule.flags }).test(s)) {
        problems.push(v('matches', `不满足正则 ${src}`));
      }
    }
  }
  if (rule.notMatches !== undefined) {
    for (const src of toArray(rule.notMatches)) {
      if (compileRegex(src, { flags: rule.flags }).test(s)) {
        problems.push(v('notMatches', `命中禁止正则 ${src}`));
      }
    }
  }
  if (typeof rule.maxLength === 'number' && s.length > rule.maxLength) {
    problems.push(v('maxLength', `长度 ${s.length} 超过上限 ${rule.maxLength}`));
  }
  if (typeof rule.minLength === 'number' && s.length < rule.minLength) {
    problems.push(v('minLength', `长度 ${s.length} 小于下限 ${rule.minLength}`));
  }
  return problems;
}

function checkPath(value, rule, ctx) {
  const problems = [];
  const notes = [];
  const raw = String(value);
  const norm = normalize(raw);

  // 1) scheme 形态的值（file:// / file:/ / http:// ...）——按路径语义解析是错的
  //
  //    分两级：
  //      · authority 形态 `scheme://host/path` —— 一律拦（v0.1.0 行为）
  //      · 非 authority 形态 `scheme:/path` / `scheme:path`，以及**段内**
  //        出现的 scheme（`/workspace/proj/file:/etc/passwd`）——
  //        仅当 URL 解析后得到**绝对路径**时拦（绕过的真实判据）。
  //        `report:2024.txt` 解析后 pathname 仍是相对的，不构成越权，放行。
  const urlInterpretations = urlPathInterpretations(norm.text);
  if (AUTHORITY_SCHEME.test(norm.text) || urlInterpretations.length > 0) {
    problems.push(
      violation('path.scheme', `路径参数含 URL scheme（${norm.text}），服务端可能按 URL 语义解析为越权路径`),
    );
  }

  // 2) bidi 控制符——单独告警（是显示欺骗，不只是不可见字符）
  if (norm.bidi.positions.length > 0) {
    problems.push(
      violation(
        'path.bidi',
        `路径含 ${norm.bidi.positions.length} 个 bidi 控制符（可改变人眼看到的字符顺序）：${describeNormalization(norm)}`,
      ),
    );
  }

  // 3) 范围检查：原始解释与归一化解释**都要**落在允许范围内。
  //    这是修复 8 个绕过的关键——服务端可能对参数做 percent 解码 / NFKC 归一 /
  //    反斜杠转换，任何一种解释落在沙箱外都必须拒绝。
  const interpretations = [];
  const rawResolved = path.resolve(ctx.workspace, expandPathLike(raw, ctx));
  interpretations.push({ label: '原始值', resolved: rawResolved });
  if (norm.changed) {
    interpretations.push({ label: '归一化后', resolved: path.resolve(ctx.workspace, norm.text) });
  }
  // URL 语义解释：`file:/etc/passwd` 会被服务端解析成 `/etc/passwd`，
  // 这是**第三种**解释，不能漏（绕过 #8）。
  for (const u of urlInterpretations) {
    interpretations.push({ label: 'URL 解析后', resolved: path.resolve(u) });
  }

  if (Array.isArray(rule.within) && rule.within.length > 0) {
    for (const it of interpretations) {
      const ok = rule.within.some((root) => isInside(resolvePath(root, ctx), it.resolved));
      if (!ok) {
        problems.push(
          violation(
            'path.within',
            `路径（${it.label}）${it.resolved} 不在允许范围内 [${rule.within.join(', ')}]`,
          ),
        );
      }
    }
  }
  if (Array.isArray(rule.outside) && rule.outside.length > 0) {
    for (const it of interpretations) {
      const hit = rule.outside.find((root) => isInside(resolvePath(root, ctx), it.resolved));
      if (hit) {
        problems.push(
          violation('path.outside', `路径（${it.label}）${it.resolved} 命中禁止范围 ${hit}`),
        );
      }
    }
  }

  // 4) 归一化改变了值但两种解释都在范围内 → 只作提示，不判违规
  //    （全角字符的正常文件名不该被拒）
  if (norm.changed) {
    notes.push(`路径经归一化后变为 ${norm.text}（${describeNormalization(norm)}）`);
  }

  return { problems, notes };
}

/**
 * URL 型参数的校验。
 *
 * **策略级 `url` 段与参数级规则要合并**（v0.2.0 修复的静默失效）：
 * 原实现只把参数规则本身传给 checkUrl，策略里写的
 * `url.deniedHosts: ["evil.com"]` **完全不起作用**——
 * 实测 `https://evil.com/x` 在策略明确禁止该主机时仍然被放行。
 * 「策略里写了黑名单却不生效」是比「没有黑名单」更危险的状态：
 * 用户会以为已经封了。
 *
 * 合并口径：策略级 `url` 段打底，参数级规则覆盖同名项。
 */
function checkUrlValue(value, rule, ctx = {}) {
  const merged = { ...(ctx.urlPolicy ?? {}), ...rule };
  const res = checkUrl(value, merged);
  if (res.ok) return { problems: [], notes: [] };
  return { problems: [violation(`url.${res.code}`, res.reason)], notes: [] };
}

function checkEnum(value, rule) {
  const values = toArray(rule.values ?? []);
  if (!values.includes(value)) {
    return [violation('enum', `值 ${JSON.stringify(value)} 不在 [${values.join(', ')}] 内`)];
  }
  return [];
}

function checkNumber(value, rule) {
  const problems = [];
  if (typeof rule.min === 'number' && value < rule.min) {
    problems.push(violation('number.min', `数值 ${value} 小于下限 ${rule.min}`));
  }
  if (typeof rule.max === 'number' && value > rule.max) {
    problems.push(violation('number.max', `数值 ${value} 超过上限 ${rule.max}`));
  }
  return problems;
}

function toArray(v) {
  return Array.isArray(v) ? v : [v];
}

function truncate(s, n = 80) {
  const str = String(s);
  return str.length > n ? `${str.slice(0, n)}…` : str;
}

/**
 * 校验单个参数是否符合规则。
 * @returns {{ok: boolean, violations: Array<{kind: string, detail: string}>, notes: string[]}}
 */
export function checkArg(value, rule, ctx) {
  if (!rule || typeof rule !== 'object') return { ok: true, violations: [], notes: [] };
  const type = rule.type ?? guessType(value);
  switch (type) {
    case 'path': {
      const { problems, notes } = checkPath(value, rule, ctx);
      return { ok: problems.length === 0, violations: problems, notes };
    }
    case 'url': {
      const { problems, notes } = checkUrlValue(value, rule, ctx);
      return { ok: problems.length === 0, violations: problems, notes };
    }
    case 'enum': {
      const problems = checkEnum(value, rule);
      return { ok: problems.length === 0, violations: problems, notes: [] };
    }
    case 'number': {
      const problems = checkNumber(value, rule);
      return { ok: problems.length === 0, violations: problems, notes: [] };
    }
    case 'boolean':
      return { ok: true, violations: [], notes: [] };
    case 'string':
    default: {
      if (value === null || value === undefined) {
        return {
          ok: rule.nullable === true,
          violations: rule.nullable === true ? [] : [violation('null', '参数为 null')],
          notes: [],
        };
      }
      const problems = checkString(value, rule, ctx);
      return { ok: problems.length === 0, violations: problems, notes: [] };
    }
  }
}

/**
 * 校验整份参数对象。
 * @returns {{ok: boolean, violations: Array<object>, notes: string[]}}
 */
export function checkArgs(args, argRules, ctx) {
  const violations = [];
  const notes = [];
  for (const [key, rule] of Object.entries(argRules ?? {})) {
    const present = Object.prototype.hasOwnProperty.call(args, key);
    if (!present) {
      if (rule.required === true) violations.push({ kind: 'required', detail: `缺少必填参数 ${key}` });
      continue;
    }
    const res = checkArg(args[key], rule, ctx);
    for (const v of res.violations) violations.push({ ...v, arg: key });
    for (const n of res.notes ?? []) notes.push(`${key}: ${n}`);
  }
  return { ok: violations.length === 0, violations, notes };
}
