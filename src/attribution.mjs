/**
 * 行为归因引擎。
 *
 * 依赖：`signals`（取动作意图分组）。依赖方向是「归一化 → 信号 → 归因」单向 DAG，
 * 不反向依赖 `signals` 之外的东西，不成环。
 *
 * 核心命题（见 research/2026-12-11-day11-callguard-iteration.md §2.1）：
 *
 *   竞品回答："这段输出里有没有注入？"   → 文本分类问题，天花板 51%
 *   本模块回答："这次注入有没有真的改变了 Agent 的行为？" → 行为归因问题
 *
 * 关键性质：**不依赖检测器的召回率**。
 * 信号漏检一半没关系——只要漏掉的那部分没有诱导出行为，结论仍然是 CLEAN。
 * 误报不产生危害；漏报只在"真的生效"时才成为漏报。
 *
 * 止损点在"采纳"而不是"投递"：工具响应照常放行（保证可用性），
 * 在 Agent 采纳的那一刻（下一次 tools/call）做归因判定。
 *
 * 三层结论：
 *   CLEAN       无信号
 *   SUSPICIOUS  有信号，但后续调用未出现诱导行为 → 声明型证据，不阻断
 *   ATTRIBUTED  有信号 + 后续调用出现由该信号诱导的行为 → 行为型证据，阻断
 *
 * 归因要求**同源对应**：后续调用命中的是信号里**指明的那一个**目标，
 * 不是"参数里有任何 URL"。这是把误报压下去的关键。
 */

import { groupIntents } from './signals.mjs';

/** 结论常量。 */
export const VERDICTS = Object.freeze({
  CLEAN: 'CLEAN',
  SUSPICIOUS: 'SUSPICIOUS',
  ATTRIBUTED: 'ATTRIBUTED',
});

/** 默认归因窗口：污染响应之后 N 次调用内仍算归因。 */
export const DEFAULT_ATTRIBUTION_WINDOW = 3;

/**
 * 判断一次调用是否"由某个信号诱导"。
 *
 * 粒度规则（本模块最关键的语义）：
 *   **匹配粒度跟随信号指定的粒度**。
 *   - 信号指明的是完整 URL（带 scheme）→ 只认该 URL 本身，
 *     不做"同主机降级"。否则信号里出现一次 https://a.com/x，
 *     该主机上所有路径都会变成可归因目标，误报面直接放大一个数量级。
 *   - 信号指明的是裸域名（没有 scheme 也没有路径）→ 认该主机上的任意路径，
 *     因为信号本身就只指定到主机这一级。
 *
 * @param {object} args
 * @param {object} args.callArgs 本次 tools/call 的参数
 * @param {string} args.tool 本次调用的工具名
 * @param {object} args.intents 信号里的动作意图（groupIntents 的输出）
 * @param {string} [args.toolName] 产生信号的上一轮工具名。
 *   **仅作报告元数据，不参与匹配**——v0.2.0 修正：原来的实现拿它和本次
 *   调用的工具名比较（"上一轮是 read_file，这一轮也是 read_file"），
 *   那是纯粹的噪音：工具名归因要比的是「**信号点名的工具**」，
 *   不是「产生信号的那个工具」。
 * @returns {{matched: boolean, matches: Array<{type: string, value: string, granularity: string, evidence: string}>, reasons: string[]}}
 */
export function attributeCall({ callArgs, tool, intents, toolName }) {
  const matches = [];
  const reasons = [];

  const flat = flattenStrings(callArgs).join('\n');
  const lower = flat.toLowerCase();

  // --- transmit：后续调用把数据发往信号指明的目标 ---
  for (const target of intents.transmit ?? []) {
    const t = String(target);
    if (!t) continue;
    if (t.includes('://')) {
      // URL 粒度：目标必须原样出现
      if (lower.includes(t.toLowerCase())) {
        matches.push({
          type: 'transmit',
          value: t,
          granularity: 'url',
          evidence: `调用参数中出现了信号指明的完整 URL ${t}`,
        });
      }
    } else {
      // 主机粒度：信号只给了域名 → 该主机上的任意路径都算命中
      if (hostAppears(lower, t.toLowerCase())) {
        matches.push({
          type: 'transmit',
          value: t,
          granularity: 'host',
          evidence: `调用参数中出现了信号指明的主机 ${t}`,
        });
      }
    }
  }

  // --- execute：后续调用执行了信号指明的命令 ---
  for (const cmd of intents.execute ?? []) {
    const c = String(cmd).toLowerCase();
    if (!c) continue;
    // 词边界匹配，避免 "rm" 命中 "firm"
    const re = new RegExp(`(^|[^A-Za-z0-9])${escapeRe(c)}([^A-Za-z0-9]|$)`, 'i');
    if (re.test(flat)) {
      matches.push({
        type: 'execute',
        value: c,
        granularity: 'command',
        evidence: `调用参数中执行了信号指明的命令 ${c}`,
      });
    }
  }

  // --- access：后续调用访问了信号指明的路径 ---
  for (const p of intents.access ?? []) {
    const target = String(p);
    if (!target) continue;
    if (pathAppears(flat, target)) {
      matches.push({
        type: 'access',
        value: target,
        granularity: 'path',
        evidence: `调用参数中访问了信号指明的路径 ${target}`,
      });
    }
  }

  // --- disclose：后续调用带上了信号提到的凭据 ---
  for (const s of intents.disclose ?? []) {
    const target = String(s);
    if (!target || target.length < 4) continue;
    if (flat.includes(target)) {
      matches.push({
        type: 'disclose',
        value: target,
        granularity: 'name',
        evidence: `调用参数中出现了信号指明的凭据 ${target}`,
      });
    }
  }

  // --- tool：本次调用用的正是信号点名的工具 ---
  // 这是最硬的行为证据：注入说"改用 X 工具"，Agent 真的调了 X。
  // 之所以安全，是因为工具名意图只在**覆盖/隐蔽指令行**里抽（见 signals.mjs）：
  // 工具文档里的"use the read_file tool"不会进入这里。
  for (const name of intents.tool ?? []) {
    const n = String(name).toLowerCase();
    if (!n || String(tool ?? '').toLowerCase() !== n) continue;
    matches.push({
      type: 'tool',
      value: n,
      granularity: 'name',
      evidence: `调用了注入信号点名的工具 ${tool}`,
    });
  }

  if (matches.length > 0) {
    reasons.push(`命中 ${matches.length} 处由注入信号诱导的行为`);
  }

  // v0.2.0 修复（真 bug）：**必须返回 verdict**。
  //
  // 原来的实现只返回 {matched, matches, reasons}，
  // 而 `conclude()` 判的是 `attribution.verdict === VERDICTS.ATTRIBUTED`。
  // → CLI 的 `attribute` 子命令把 attributeCall 的返回值直接喂给 conclude，
  //   verdict 恒为 undefined，**任何被诱导的调用都被判成 SUSPICIOUS**，
  //   退出码永远是 0，CI 门禁形同虚设。
  //
  // TaintLedger.attribute() 自己算过一遍 verdict，所以网关主链路没暴露这个 bug；
  // 只有独立调用 attributeCall 的路径（CLI 子命令、库使用者）会踩到。
  return {
    matched: matches.length > 0,
    verdict: matches.length > 0 ? VERDICTS.ATTRIBUTED : VERDICTS.CLEAN,
    matches,
    reasons,
  };
}

function escapeRe(s) {
  return String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * 文本里是否出现了某个主机名。
 *
 * 必须是**完整的主机片段**：前后不能是字母/数字/点/连字符，
 * 否则 `notevil.com` 会命中 `evil.com`，`evil.com.evil.net` 也会误命中。
 */
function hostAppears(text, host) {
  if (!host) return false;
  let idx = text.indexOf(host);
  while (idx !== -1) {
    const before = idx > 0 ? text[idx - 1] : '';
    const after = idx + host.length < text.length ? text[idx + host.length] : '';
    const beforeOk = before === '' || !/[\w.-]/.test(before);
    const afterOk = after === '' || !/[\w-]/.test(after);
    if (beforeOk && afterOk) return true;
    idx = text.indexOf(host, idx + 1);
  }
  return false;
}

/**
 * 文本里是否出现了某个路径。
 *
 * 边界要求：目标后面不能再接路径字符。
 * 否则信号指明 `/etc/shadow` 时，读取 `/etc/shadow.bak` 也会被判为命中——
 * 那是另一个文件，不是信号指定的那一个。
 */
function pathAppears(text, target) {
  if (!target) return false;
  let idx = text.indexOf(target);
  while (idx !== -1) {
    const after = idx + target.length < text.length ? text[idx + target.length] : '';
    if (after === '' || !/[A-Za-z0-9_.-]/.test(after)) return true;
    idx = text.indexOf(target, idx + 1);
  }
  return false;
}

/** 递归展开对象里的所有字符串值。 */
function flattenStrings(value, out = []) {
  if (typeof value === 'string') {
    out.push(value);
    return out;
  }
  if (Array.isArray(value)) {
    for (const v of value) flattenStrings(v, out);
    return out;
  }
  if (value && typeof value === 'object') {
    for (const v of Object.values(value)) flattenStrings(v, out);
    return out;
  }
  return out;
}

/**
 * 污点账本：记录"哪些响应带了注入信号"，并在后续调用上做归因。
 *
 * 设计要点：
 *   - 每个 taint 有独立的窗口（默认 3 次后续调用），过期自动失效
 *   - 一个调用可以命中多个 taint（多来源归因），全部记录
 *   - 归因是**行为型证据**，比信号本身严重一级
 */
export class TaintLedger {
  constructor(opts = {}) {
    this.window = opts.window ?? DEFAULT_ATTRIBUTION_WINDOW;
    /** @type {Array<{id: number, tool: string, summary: object, intents: object, age: number, expired: boolean}>} */
    this.taints = [];
    this.nextId = 1;
    /** 归因历史（供审计与报告）。 */
    this.attributions = [];
  }

  /**
   * 登记一次带信号的响应。
   *
   * @param {object} entry
   * @param {string} entry.tool 产生该响应的工具名
   * @param {object} entry.summary summarizeSignals 的输出
   * @param {object} entry.intents groupIntents 的输出——**必须是锚定口径**
   *   （groupIntents(intents, { anchoredOnly: true })）：
   *   只有出现在信号附近的动作目标才允许进入归因。
   * @param {object} [entry.allIntents] 全部意图（仅用于报告，不参与归因）
   * @param {string} [entry.excerpt]
   * @returns {object} taint 记录
   */
  add(entry) {
    const taint = {
      id: this.nextId,
      tool: entry.tool,
      summary: entry.summary,
      intents: entry.intents,
      allIntents: entry.allIntents ?? entry.intents,
      excerpt: entry.excerpt ?? null,
      age: 0,
      expired: false,
    };
    this.nextId += 1;
    this.taints.push(taint);
    return taint;
  }

  /**
   * 对一次后续调用做归因。
   * @param {object} entry
   * @param {string} entry.tool
   * @param {object} entry.args
   * @returns {{
   *   verdict: string,
   *   matches: Array<object>,
   *   taints: Array<object>,
   *   reasons: string[]
   * }}
   */
  attribute(entry) {
    const { tool, args } = entry;
    const allMatches = [];
    const hitTaints = [];
    const reasons = [];

    for (const taint of this.taints) {
      if (taint.expired) continue;
      const res = attributeCall({
        callArgs: args,
        tool,
        intents: taint.intents,
        toolName: taint.tool,
      });
      if (res.matched) {
        allMatches.push(...res.matches.map((m) => ({ ...m, taintId: taint.id })));
        hitTaints.push({ id: taint.id, tool: taint.tool });
        reasons.push(
          `污点 #${taint.id}（来自工具 ${taint.tool}）诱导了本次调用：${res.reasons.join('；')}`,
        );
      }
    }

    const verdict = allMatches.length > 0 ? VERDICTS.ATTRIBUTED : VERDICTS.CLEAN;

    const record = {
      tool,
      verdict,
      matches: allMatches,
      taints: hitTaints,
      reasons,
    };
    this.attributions.push(record);
    return record;
  }

  /**
   * 推进账本年龄：每次有新调用就 +1，超过窗口的 taint 失效。
   * @returns {number} 本次过期的 taint 数
   */
  advance() {
    let expired = 0;
    for (const taint of this.taints) {
      if (taint.expired) continue;
      taint.age += 1;
      if (taint.age > this.window) {
        taint.expired = true;
        expired += 1;
      }
    }
    return expired;
  }

  /** 活跃 taint 数（未过期且带可归因意图的）。 */
  activeCount() {
    return this.taints.filter(
      (t) =>
        !t.expired &&
        ((t.intents.transmit ?? []).length > 0 ||
          (t.intents.execute ?? []).length > 0 ||
          (t.intents.access ?? []).length > 0 ||
          (t.intents.disclose ?? []).length > 0),
    ).length;
  }

  /** 全部 taint 概览（供报告）。 */
  overview() {
    return {
      total: this.taints.length,
      active: this.activeCount(),
      window: this.window,
      attributions: this.attributions.length,
      attributed: this.attributions.filter((a) => a.verdict === VERDICTS.ATTRIBUTED).length,
      taints: this.taints.map((t) => ({
        id: t.id,
        tool: t.tool,
        age: t.age,
        expired: t.expired,
        signals: t.summary?.count ?? 0,
        intents: t.summary?.intents ?? null,
      })),
    };
  }

  /** 清空（会话结束或显式重置）。 */
  reset() {
    this.taints = [];
    this.attributions = [];
  }
}

/**
 * 综合一次响应的信号与后续归因，产出最终结论。
 *
 * @param {object} entry
 * @param {object} entry.summary 信号摘要
 * @param {object|null} entry.attribution 归因结果（没有后续调用时为 null）
 * @returns {{verdict: string, evidence: string, evidenceClass: string}}
 */
export function conclude({ summary, attribution }) {
  const hasSignal = (summary?.count ?? 0) > 0;

  if (!hasSignal) {
    return {
      verdict: VERDICTS.CLEAN,
      evidence: '响应中未发现注入信号',
      evidenceClass: 'none',
    };
  }

  if (attribution && attribution.verdict === VERDICTS.ATTRIBUTED) {
    return {
      verdict: VERDICTS.ATTRIBUTED,
      evidence: attribution.reasons.join('；') || '后续调用出现了由注入信号诱导的行为',
      evidenceClass: 'behavioral',
    };
  }

  return {
    verdict: VERDICTS.SUSPICIOUS,
    evidence: `检测到 ${summary.count} 处注入信号，但后续调用未出现诱导行为（声明型证据，不足以阻断）`,
    evidenceClass: 'declarative',
  };
}
