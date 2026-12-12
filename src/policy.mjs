/**
 * 策略加载 / 校验 / 归一化。
 *
 * 策略是纯数据（JSON），所有行为都由它决定——代码里不写业务常量。
 */

import fs from 'node:fs';
import path from 'node:path';
import { PolicyError } from './matcher.mjs';

export const ACTIONS = new Set(['allow', 'deny', 'ask']);

/** 注入信号提取的三个层，可单独开关。 */
export const SIGNAL_LAYERS = Object.freeze(['L1', 'L2', 'L3']);

export const DEFAULT_POLICY = Object.freeze({
  version: 1,
  defaultAction: 'deny',
  tools: {},
  redact: { mode: 'both', patterns: [], disabled: [] },
  secrets: {},
  budget: {},
  audit: { includeArgs: true, includeResultPreview: false, maxPreviewBytes: 200 },
  injection: {
    enabled: false,
    layers: { L1: true, L2: true, L3: true },
    maxDepth: 2,
    attributionWindow: 3,
    action: 'deny',
  },
  url: {
    allowedSchemes: ['http', 'https'],
    allowedHosts: [],
    deniedHosts: [],
    allowPrivate: false,
    allowMetadata: false,
    allowUserInfo: false,
  },
});

/** 从 JSON 文件或对象加载策略。 */
export function loadPolicy(source, { baseDir = process.cwd() } = {}) {
  let raw;
  if (typeof source === 'string') {
    const file = path.resolve(baseDir, source);
    let text;
    try {
      text = fs.readFileSync(file, 'utf8');
    } catch (err) {
      throw new PolicyError(`读取策略文件失败 ${file}: ${err.message}`);
    }
    try {
      raw = JSON.parse(text);
    } catch (err) {
      throw new PolicyError(`策略文件不是合法 JSON ${file}: ${err.message}`);
    }
  } else {
    raw = source;
  }
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new PolicyError('策略必须是一个 JSON 对象');
  }
  return normalizePolicy(raw, { baseDir });
}

export function normalizePolicy(raw, { baseDir = process.cwd() } = {}) {
  const policy = {
    ...DEFAULT_POLICY,
    ...raw,
    tools: {},
    redact: { ...DEFAULT_POLICY.redact, ...(raw.redact ?? {}) },
    secrets: raw.secrets ?? {},
    budget: { ...(raw.budget ?? {}) },
    audit: { ...DEFAULT_POLICY.audit, ...(raw.audit ?? {}) },
    injection: { ...DEFAULT_POLICY.injection, ...(raw.injection ?? {}) },
    url: { ...DEFAULT_POLICY.url, ...(raw.url ?? {}) },
  };

  if (!ACTIONS.has(policy.defaultAction)) {
    throw new PolicyError(`defaultAction 非法: ${policy.defaultAction}（应为 allow/deny/ask）`);
  }

  // 注入检测段校验
  const inj = policy.injection;
  inj.layers = { ...DEFAULT_POLICY.injection.layers, ...(raw.injection?.layers ?? {}) };
  for (const layer of Object.keys(inj.layers)) {
    if (!SIGNAL_LAYERS.includes(layer)) {
      throw new PolicyError(`injection.layers 含未知层: ${layer}（应为 ${SIGNAL_LAYERS.join('/')}）`);
    }
  }
  if (!Number.isInteger(inj.maxDepth) || inj.maxDepth < 1 || inj.maxDepth > 6) {
    throw new PolicyError(`injection.maxDepth 非法: ${inj.maxDepth}（应为 1–6 的整数）`);
  }
  if (!Number.isInteger(inj.attributionWindow) || inj.attributionWindow < 0) {
    throw new PolicyError(`injection.attributionWindow 非法: ${inj.attributionWindow}（应为非负整数）`);
  }
  if (!ACTIONS.has(inj.action) && inj.action !== 'log') {
    throw new PolicyError(`injection.action 非法: ${inj.action}（应为 allow/deny/ask/log）`);
  }

  // URL 段校验
  const url = policy.url;
  url.allowedSchemes = toArray(url.allowedSchemes).map((s) => String(s).toLowerCase());
  url.allowedHosts = toArray(url.allowedHosts);
  url.deniedHosts = toArray(url.deniedHosts);
  if (url.allowedHosts.length > 0 && url.deniedHosts.length > 0) {
    const overlap = url.allowedHosts.filter((a) => url.deniedHosts.includes(a));
    if (overlap.length > 0) {
      throw new PolicyError(`url.allowedHosts 与 url.deniedHosts 冲突: ${overlap.join(', ')}`);
    }
  }

  for (const [name, rule] of Object.entries(raw.tools ?? {})) {
    if (!rule || typeof rule !== 'object') {
      throw new PolicyError(`工具 ${name} 的规则必须是一个对象`);
    }
    if (rule.action !== undefined && !ACTIONS.has(rule.action)) {
      throw new PolicyError(`工具 ${name} 的 action 非法: ${rule.action}`);
    }
    if (rule.onViolation !== undefined && !ACTIONS.has(rule.onViolation)) {
      throw new PolicyError(`工具 ${name} 的 onViolation 非法: ${rule.onViolation}`);
    }
    policy.tools[name] = {
      action: rule.action ?? null,
      onViolation: rule.onViolation ?? 'deny',
      argRules: rule.argRules ?? rule.args ?? {},
      denyPatterns: toArray(rule.denyPatterns),
      hide: rule.hide === true,
      maxResultBytes: typeof rule.maxResultBytes === 'number' ? rule.maxResultBytes : null,
      note: typeof rule.note === 'string' ? rule.note : '',
    };
  }

  policy.baseDir = baseDir;
  policy.globalDenyPatterns = toArray(raw.denyPatterns);
  policy.secretsBaseDir = raw.secretsBaseDir ? path.resolve(baseDir, raw.secretsBaseDir) : baseDir;
  return policy;
}

function toArray(v) {
  if (v === undefined || v === null) return [];
  return Array.isArray(v) ? v : [v];
}
