/**
 * 策略锁（纯叶子模块：零内部 import）。
 *
 * 要解决的问题：**策略被悄悄放宽**是最容易被忽略的攻击面。
 * 代码审计会看源码改动，但策略文件常常躺在仓库里没人 review；
 * 一次 "把 deny 改成 allow" 的提交就能让整个网关形同虚设。
 *
 * 做法：把策略的**规范化语义内容**算出一个指纹，写进锁文件。
 * CI 里跑 `verify`，指纹对不上就失败。
 *
 * 关键约束（Day 9 的教训）：
 *   - 指纹载荷**绝不能含时间戳/绝对路径/机器相关信息** → 否则跨机器无法复现
 *   - 指纹必须由**语义内容**算出，不能由文件字节算出
 *     （否则改个缩进/键顺序就报警，噪声淹没信号）
 *   - 指纹**不构成密码学信任根**——能改策略的人也能改锁文件。
 *     诚实的说法：**信任根是 git（code review），不是哈希**。
 */

import { createHash } from 'node:crypto';

/**
 * 计算策略的规范语义指纹。
 *
 * 规范化规则：
 *   - 只取影响行为的字段（version / defaultAction / tools / redact / secrets / budget / audit）
 *   - 对象的键按字典序排序（消除键顺序差异）
 *   - 数组**保持原顺序**（顺序在语义上有意义，例如 denyPatterns 的顺序）
 *   - 去掉纯装饰字段（note / comment）
 *
 * @param {object} policy 已归一化的策略
 * @returns {string} 形如 "sha256:ab12cd34..."
 */
export function policyFingerprint(policy) {
  const canonical = canonicalizePolicy(policy);
  const json = JSON.stringify(canonical);
  const hash = createHash('sha256').update(json, 'utf8').digest('hex');
  return `sha256:${hash.slice(0, 32)}`;
}

/**
 * 把策略折叠成语义规范形式。
 * @param {object} policy
 * @returns {object}
 */
export function canonicalizePolicy(policy) {
  const p = policy ?? {};
  const out = {
    version: p.version ?? 1,
    defaultAction: p.defaultAction ?? 'deny',
    tools: {},
    redact: {},
    secrets: {},
    budget: {},
    audit: {},
  };

  // tools：逐个工具取影响行为的字段，键排序
  for (const name of Object.keys(p.tools ?? {}).sort()) {
    const rule = p.tools[name] ?? {};
    out.tools[name] = {
      action: rule.action ?? null,
      onViolation: rule.onViolation ?? 'deny',
      hide: rule.hide === true,
      maxResultBytes: rule.maxResultBytes ?? null,
      argRules: sortKeys(rule.argRules ?? {}),
      denyPatterns: [...(rule.denyPatterns ?? [])],
      // note 是给人看的注释，不进指纹
    };
  }

  // redact：模式内容影响行为，名字也影响替换标签
  const redact = p.redact ?? {};
  out.redact = {
    mode: redact.mode ?? 'both',
    disabled: [...(redact.disabled ?? [])].sort(),
    patterns: (redact.patterns ?? []).map((r) => ({
      name: r.name ?? 'custom',
      re: r.re,
      flags: r.flags ?? '',
      group: r.group ?? 0,
    })),
  };

  // secrets：只取"从哪里取"，不取值本身（值不该进仓库）
  for (const name of Object.keys(p.secrets ?? {}).sort()) {
    const s = p.secrets[name] ?? {};
    out.secrets[name] = {
      env: s.env ?? null,
      file: s.file ?? null,
      literal: s.literal ? '[literal]' : null,
    };
  }

  out.budget = sortKeys(p.budget ?? {});
  out.audit = sortKeys(p.audit ?? {});
  return out;
}

/** 递归按键排序（数组保持顺序）。 */
function sortKeys(value) {
  if (Array.isArray(value)) return value.map(sortKeys);
  if (value && typeof value === 'object') {
    const out = {};
    for (const k of Object.keys(value).sort()) out[k] = sortKeys(value[k]);
    return out;
  }
  return value;
}

/**
 * 生成锁文件内容。
 *
 * 载荷里**不含时间戳**：锁文件必须能跨机器、跨时间复现，
 * 加了时间戳就变成"每次生成都不一样"，无法用于 CI 比对。
 *
 * @param {object} policy
 * @param {object} [opts]
 * @param {string} [opts.note] 人工备注（不进指纹）
 * @returns {object} 锁文件对象
 */
export function buildLock(policy, opts = {}) {
  return {
    version: 1,
    tool: 'callguard',
    fingerprint: policyFingerprint(policy),
    policy: canonicalizePolicy(policy),
    ...(opts.note ? { note: opts.note } : {}),
  };
}

/**
 * 校验锁文件与当前策略是否一致。
 *
 * @param {object} lock 锁文件
 * @param {object} policy 当前策略
 * @returns {{ok: boolean, expected: string, actual: string, reason: string|null}}
 */
export function verifyLock(lock, policy) {
  const actual = policyFingerprint(policy);

  if (!lock || typeof lock !== 'object') {
    return { ok: false, expected: null, actual, reason: '锁文件内容为空或不是对象' };
  }
  if (typeof lock.fingerprint !== 'string' || !lock.fingerprint) {
    return { ok: false, expected: null, actual, reason: '锁文件缺少 fingerprint 字段' };
  }

  const expected = lock.fingerprint;
  if (expected === actual) {
    return { ok: true, expected, actual, reason: null };
  }

  // 区分"策略放宽"和"其他改动"——放宽更危险，需要单独提示
  const lockedPolicy = lock.policy;
  let direction = 'changed';
  if (lockedPolicy && typeof lockedPolicy === 'object') {
    const nowPolicy = canonicalizePolicy(policy);
    const relaxed = detectRelaxation(lockedPolicy, nowPolicy);
    if (relaxed.length > 0) {
      return {
        ok: false,
        expected,
        actual,
        reason: `策略指纹不匹配，且检测到 ${relaxed.length} 处放宽：${relaxed.join('；')}`,
        relaxed,
      };
    }
  }

  return {
    ok: false,
    expected,
    actual,
    reason: '策略指纹不匹配：当前策略与锁文件记录的不是同一份策略',
    relaxed: [],
  };
}

/**
 * 找出策略中的"放宽"改动。
 * 放宽 = 权限变多 / 限制变松。
 *
 * @param {object} before 锁文件里的策略
 * @param {object} after 当前策略
 * @returns {string[]} 放宽点描述
 */
export function detectRelaxation(before, after) {
  const relaxed = [];

  // defaultAction: deny → allow 是放宽
  const beforeDefault = before.defaultAction ?? 'deny';
  const afterDefault = after.defaultAction ?? 'deny';
  if (beforeDefault === 'deny' && afterDefault === 'allow') {
    relaxed.push(`defaultAction 由 deny 放宽为 allow`);
  }

  // 工具级 action
  const names = new Set([...Object.keys(before.tools ?? {}), ...Object.keys(after.tools ?? {})]);
  for (const name of [...names].sort()) {
    const b = before.tools?.[name];
    const a = after.tools?.[name];
    const bAction = b?.action ?? null;
    const aAction = a?.action ?? null;
    if (bAction === 'deny' && aAction === 'allow') {
      relaxed.push(`工具 ${name} 的 action 由 deny 放宽为 allow`);
    }
    if (bAction === 'ask' && aAction === 'allow') {
      relaxed.push(`工具 ${name} 的 action 由 ask 放宽为 allow`);
    }
    // 新增 allow 规则（原本未配置 → allow）
    if (bAction === null && aAction === 'allow') {
      relaxed.push(`工具 ${name} 新增了 allow 规则`);
    }
    // 隐藏的工具被放出来
    if (b?.hide === true && a?.hide === false) {
      relaxed.push(`工具 ${name} 由隐藏改为可见`);
    }
    // 校验规则变少
    const bRules = Object.keys(b?.argRules ?? {}).length;
    const aRules = Object.keys(a?.argRules ?? {}).length;
    if (aRules < bRules) {
      relaxed.push(`工具 ${name} 的参数校验规则减少（${bRules} → ${aRules}）`);
    }
    // 禁止模式变少
    const bPat = (b?.denyPatterns ?? []).length;
    const aPat = (a?.denyPatterns ?? []).length;
    if (aPat < bPat) {
      relaxed.push(`工具 ${name} 的禁止模式减少（${bPat} → ${aPat}）`);
    }
  }

  // 脱敏范围缩小
  const bMode = before.redact?.mode ?? 'both';
  const aMode = after.redact?.mode ?? 'both';
  if (bMode === 'both' && aMode !== 'both') {
    relaxed.push(`脱敏范围由 both 收窄为 ${aMode}`);
  }
  const bDisabled = (before.redact?.disabled ?? []).length;
  const aDisabled = (after.redact?.disabled ?? []).length;
  if (aDisabled > bDisabled) {
    relaxed.push(`被禁用的脱敏规则增加（${bDisabled} → ${aDisabled}）`);
  }

  // 预算放宽
  const bBudget = before.budget ?? {};
  const aBudget = after.budget ?? {};
  for (const key of ['maxCalls', 'maxResultBytes', 'maxTotalResultBytes']) {
    if (typeof aBudget[key] === 'number' && typeof bBudget[key] === 'number') {
      if (aBudget[key] > bBudget[key]) {
        relaxed.push(`预算 ${key} 由 ${bBudget[key]} 放宽为 ${aBudget[key]}`);
      }
    } else if (typeof aBudget[key] === 'number' && bBudget[key] === undefined) {
      relaxed.push(`新增预算上限 ${key}=${aBudget[key]}`);
    }
  }

  return relaxed;
}
