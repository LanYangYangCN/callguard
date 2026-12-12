/**
 * 决策引擎：给定策略 + 工具名 + 参数，产出 allow / deny / ask。
 *
 * 判定顺序（先拒后放）：
 *   1. 全局 denyPatterns 命中任意参数 → deny
 *   2. 工具级 denyPatterns 命中 → deny
 *   3. argRules 校验失败 → 走 onViolation（默认 deny）
 *   4. 取工具 action，未配置则落到 defaultAction
 */

import { checkArgs, compileRegex } from './matcher.mjs';

export function decide({ policy, tool, args = {}, workspace }) {
  // ctx 里带上策略级 url 段：参数级 url 规则没写到的项从这里继承。
  // 不带的话策略里的 url.deniedHosts / url.allowedSchemes 会被静默忽略
  // （v0.2.0 修复，见 matcher.mjs 的 checkUrlValue 注释）。
  const ctx = { workspace, tool, urlPolicy: policy.url ?? {} };
  const rule = policy.tools?.[tool] ?? null;
  const violations = [];
  const notes = [];

  const globalHit = matchPatterns(policy.globalDenyPatterns ?? [], args);
  if (globalHit) {
    return finalize({
      policy,
      tool,
      action: 'deny',
      reason: `命中全局禁止模式 ${globalHit.source}`,
      rule,
      violations: [{ kind: 'denyPattern', detail: globalHit.detail }],
    });
  }

  if (rule) {
    const toolHit = matchPatterns(rule.denyPatterns, args);
    if (toolHit) {
      return finalize({
        policy,
        tool,
        action: 'deny',
        reason: `命中工具 ${tool} 的禁止模式 ${toolHit.source}`,
        rule,
        violations: [{ kind: 'denyPattern', detail: toolHit.detail }],
      });
    }

    const checked = checkArgs(args, rule.argRules, ctx);
    for (const n of checked.notes ?? []) notes.push(n);
    if (!checked.ok) {
      violations.push(...checked.violations);
      const action = rule.onViolation ?? 'deny';
      return finalize({
        policy,
        tool,
        action,
        reason: `参数校验未通过：${checked.violations.map((v) => v.detail).join('；')}`,
        rule,
        violations,
        notes,
      });
    }
  }

  const action = rule?.action ?? policy.defaultAction;
  const reason =
    action === 'deny'
      ? rule
        ? `工具 ${tool} 被策略显式拒绝`
        : `工具 ${tool} 未在策略中配置，落到默认动作 ${policy.defaultAction}`
      : action === 'ask'
        ? `工具 ${tool} 需要人工确认`
        : `工具 ${tool} 命中允许规则`;

  return finalize({ policy, tool, action, reason, rule, violations, notes });
}

function finalize({ policy, tool, action, reason, rule, violations, notes }) {
  return {
    tool,
    action,
    reason,
    rule: rule?.note || rule?.action || null,
    violations: violations ?? [],
    notes: notes ?? [],
    matched: Boolean(rule),
  };
}

/** 在所有字符串型参数值里跑正则；命中返回第一条。 */
function matchPatterns(patterns, args) {
  for (const source of patterns) {
    if (typeof source !== 'string') continue;
    const re = compileRegex(source);
    for (const [key, value] of Object.entries(args ?? {})) {
      if (typeof value !== 'string') continue;
      const m = re.exec(value);
      if (m) {
        return { source, detail: `参数 ${key} 命中 ${source}：${m[0].slice(0, 60)}` };
      }
    }
  }
  return null;
}
