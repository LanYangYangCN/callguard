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
 *
 * **必须覆盖所有影响行为的段**（v0.2.0 修复的严重缺陷）：
 * 原实现只取 version / defaultAction / tools / redact / secrets / budget / audit，
 * **漏掉了 `url` 与 `injection` 两段**。后果是实测可复现的：
 * 把 `url.deniedHosts` 清空、或把 `injection.enabled` 改成 false，
 * 策略指纹**纹丝不动** → CI 里的 `verify` 照常通过 →
 * 「SSRF 主机黑名单被清空」「注入检测被整体关掉」这种最典型的
 * 安全降级，恰恰是这把锁最该拦的改动，它一个都拦不住。
 *
 * 漏一段的代价不对称：多算一段只是让指纹更敏感，
 * 漏算一段会让**整个特性在最重要的场景下失效**。
 *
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
    url: {},
    injection: {},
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

  // url 段：SSRF 防护的全局规则。协议白名单 / 主机黑白名单 / 内网开关
  // 每一项都直接影响"能不能打到内网"，必须进指纹。
  const url = p.url ?? {};
  out.url = {
    allowedSchemes: [...(url.allowedSchemes ?? [])].map((s) => String(s).toLowerCase()).sort(),
    allowedHosts: [...(url.allowedHosts ?? [])].sort(),
    deniedHosts: [...(url.deniedHosts ?? [])].sort(),
    allowPrivate: url.allowPrivate === true,
    allowMetadata: url.allowMetadata === true,
    allowUserInfo: url.allowUserInfo === true,
  };

  // injection 段：响应侧信号提取与行为归因。
  // `enabled` 从 true 改成 false 是"把整个检测关掉"，属于最典型的安全降级。
  const inj = p.injection ?? {};
  const layers = inj.layers ?? {};
  out.injection = {
    enabled: inj.enabled === true,
    layers: {
      L1: layers.L1 !== false,
      L2: layers.L2 !== false,
      L3: layers.L3 !== false,
    },
    maxDepth: inj.maxDepth ?? 2,
    attributionWindow: inj.attributionWindow ?? 3,
    action: inj.action ?? 'deny',
  };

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
    // 参数级 url 规则（SSRF 防护）——数量不变也可能是放宽
    relaxed.push(
      ...detectArgUrlRelaxation(
        name,
        b?.argRules ?? {},
        a?.argRules ?? {},
        before.url ?? {},
        after.url ?? {},
      ),
    );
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

  // --- url 段（SSRF 防护）---
  // v0.2.0 新增：这两段在 v0.1.0 的规范化形式里根本不存在，
  // 于是「清空主机黑名单」「允许内网」这类改动指纹不变、也判不出方向。
  relaxed.push(...detectUrlRelaxation(before.url ?? {}, after.url ?? {}));

  // --- injection 段（注入检测与归因）---
  relaxed.push(...detectInjectionRelaxation(before.injection ?? {}, after.injection ?? {}));

  return relaxed;
}

/**
 * url 段的放宽检测。
 *
 * 口径提示：`allowedHosts` 是**白名单**，语义与黑名单相反——
 * 空数组表示"不限制主机"，非空表示"只允许这些主机"。
 * 所以 `[] → ['example.com']` 是**收紧**，`['example.com'] → []` 是**放宽**。
 * 把白名单当黑名单处理会把方向判反。
 */
function detectUrlRelaxation(before, after, label = 'url') {
  const relaxed = [];

  // 协议白名单：新增协议 = 放宽
  const bSchemes = new Set((before.allowedSchemes ?? []).map((s) => String(s).toLowerCase()));
  const aSchemes = new Set((after.allowedSchemes ?? []).map((s) => String(s).toLowerCase()));
  const addedSchemes = [...aSchemes].filter((s) => !bSchemes.has(s)).sort();
  if (addedSchemes.length > 0) {
    relaxed.push(`${label} 协议白名单新增 ${addedSchemes.join(', ')}`);
  }

  // 主机白名单：非空 → 空 = 取消限制（放宽）
  const bAllowed = before.allowedHosts ?? [];
  const aAllowed = after.allowedHosts ?? [];
  if (bAllowed.length > 0 && aAllowed.length === 0) {
    relaxed.push(`${label} 主机白名单被清空（不再限制目标主机）`);
  }

  // 主机黑名单：减少 = 放宽
  const bDenied = new Set(before.deniedHosts ?? []);
  const aDenied = new Set(after.deniedHosts ?? []);
  const removedHosts = [...bDenied].filter((h) => !aDenied.has(h)).sort();
  if (removedHosts.length > 0) {
    relaxed.push(`${label} 主机黑名单移除了 ${removedHosts.join(', ')}`);
  }

  // 内网 / 元数据 / 内嵌凭证开关
  for (const [key, desc] of [
    ['allowPrivate', '允许内网地址'],
    ['allowMetadata', '允许云元数据地址'],
    ['allowUserInfo', '允许 URL 内嵌凭证'],
  ]) {
    if (after[key] === true && before[key] !== true) {
      relaxed.push(`${label}.${key} 打开（${desc}）`);
    }
  }

  return relaxed;
}

/**
 * **参数级** url 规则的放宽检测。
 *
 * v0.2.0 的漏网之鱼（实测复现）：参数级 url 规则在 matcher 里是
 * `{ ...policy.url, ...rule }` —— **整体覆盖**策略级 url 段。
 * 所以参数级放宽同样是在放宽 SSRF 防护，但策略级的检测完全看不见它。
 *
 * 更隐蔽的一种：把某个参数的 `type` 从 `url` 改成 `string`，
 * 等于**悄悄取消了它的 SSRF 校验**——而"参数校验规则数量"没变
 * （只变类型），`argRules` 数量检查完全看不见。
 *
 * 判定口径用**有效策略**（策略级 url 段被参数级规则覆盖后的结果），
 * 而不是参数级规则本身——因为参数级规则里可能只写了一半字段，
 * 剩下的要落到策略级。
 *
 * @param {string} toolName 工具名
 * @param {object} bRules before 的 argRules
 * @param {object} aRules after 的 argRules
 * @param {object} policyUrlBefore before 的策略级 url 段
 * @param {object} policyUrlAfter after 的策略级 url 段
 * @returns {string[]} 放宽点描述
 */
function detectArgUrlRelaxation(toolName, bRules, aRules, policyUrlBefore, policyUrlAfter) {
  const relaxed = [];
  const argNames = new Set([...Object.keys(bRules), ...Object.keys(aRules)]);

  for (const arg of [...argNames].sort()) {
    const bRule = bRules[arg] ?? null;
    const aRule = aRules[arg] ?? null;
    const bIsUrl = bRule?.type === 'url';
    const aIsUrl = aRule?.type === 'url';
    const label = `工具 ${toolName} 参数 ${arg} 的 url`;

    // url 校验被摘掉 = SSRF 防护对这个参数直接失效
    if (bIsUrl && !aIsUrl) {
      const to = aRule ? `type: ${aRule.type}` : '（规则被删除）';
      relaxed.push(`${label} 校验被移除（type: url → ${to}），该参数的 SSRF 防护失效`);
      continue;
    }

    // 之前不是 url 规则、现在才是 → 是**新增**校验，属于收紧，不报
    if (!bIsUrl || !aIsUrl) continue;

    const bEffective = { ...policyUrlBefore, ...bRule };
    const aEffective = { ...policyUrlAfter, ...aRule };
    relaxed.push(...detectUrlRelaxation(bEffective, aEffective, label));
  }

  return relaxed;
}

/** injection 段的放宽检测。 */
function detectInjectionRelaxation(before, after) {
  const relaxed = [];

  if (before.enabled === true && after.enabled !== true) {
    relaxed.push('注入检测被整体关闭（injection.enabled: true → false）');
  }

  // 某一层被关掉 = 检测覆盖面缩小
  const bLayers = before.layers ?? {};
  const aLayers = after.layers ?? {};
  for (const layer of ['L1', 'L2', 'L3']) {
    if (bLayers[layer] !== false && aLayers[layer] === false) {
      relaxed.push(`注入信号层 ${layer} 被关闭`);
    }
  }

  // 归因窗口缩小 = 可归因的机会变少
  const bWindow = before.attributionWindow ?? 3;
  const aWindow = after.attributionWindow ?? 3;
  if (typeof aWindow === 'number' && typeof bWindow === 'number' && aWindow < bWindow) {
    relaxed.push(`归因窗口由 ${bWindow} 缩小为 ${aWindow}`);
  }

  // 解码深度缩小 = 看得更少
  const bDepth = before.maxDepth ?? 2;
  const aDepth = after.maxDepth ?? 2;
  if (typeof aDepth === 'number' && typeof bDepth === 'number' && aDepth < bDepth) {
    relaxed.push(`编码解码深度由 ${bDepth} 缩小为 ${aDepth}`);
  }

  // 处置动作变松：deny > ask > log > allow
  const strictness = { deny: 3, ask: 2, log: 1, allow: 0 };
  const bAction = before.action ?? 'deny';
  const aAction = after.action ?? 'deny';
  if ((strictness[aAction] ?? 0) < (strictness[bAction] ?? 0)) {
    relaxed.push(`注入归因的处置动作由 ${bAction} 放宽为 ${aAction}`);
  }

  return relaxed;
}
