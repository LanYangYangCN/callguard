/**
 * CallGuard 公共 API。
 *
 * 既可以当 CLI 用，也可以作为库嵌进自己的工具链里
 * （比如在自研 Agent 里复用策略引擎与脱敏引擎）。
 */

export { loadPolicy, normalizePolicy, DEFAULT_POLICY, ACTIONS, SIGNAL_LAYERS } from './policy.mjs';
export { decide } from './decide.mjs';
export {
  checkArg,
  checkArgs,
  compileRegex,
  isInside,
  resolvePath,
  expandPathLike,
  normalizePathValue,
  PolicyError,
} from './matcher.mjs';
export { compileRedact, BUILTIN_DETECTORS, fingerprint, escapeRegExp, summarizeHits } from './redact.mjs';
export { injectSecrets, findPlaceholders, resolveSecret, SecretError } from './secrets.mjs';
export { Budget } from './budget.mjs';
export { AuditLog, readAudit, summarizeAudit } from './audit.mjs';
export { createGateway, runGateway } from './proxy.mjs';
export { createLogger } from './logger.mjs';
export { createConfirmer } from './prompt.mjs';
export {
  isRequest,
  isNotification,
  isResponse,
  parseLine,
  jsonRpcError,
  jsonRpcResult,
  denialError,
  budgetError,
  extractText,
  textResult,
  ERR_DENIED,
  ERR_BUDGET,
  ERR_POLICY,
} from './msg.mjs';

// ---- v0.2.0：Unicode / 编码归一化 ----
export {
  normalize,
  decodePercent,
  stripZeroWidth,
  findBidiControls,
  nfkc,
  normalizeSeparators,
  hasFullwidth,
  describeNormalization,
  BIDI_CONTROLS,
  ZERO_WIDTH,
  MAX_DECODE_ROUNDS,
} from './normalize.mjs';

// ---- v0.2.0：SSRF 防护 ----
export {
  checkUrl,
  classifyHost,
  hostMatches,
  extractUrls,
  METADATA_HOSTS,
  DEFAULT_ALLOWED_SCHEMES,
} from './ssrf.mjs';

// ---- v0.2.0：注入信号提取 ----
export { extractSignals, groupIntents, summarizeSignals } from './signals.mjs';

// ---- v0.2.0：行为归因 ----
export { TaintLedger, attributeCall, conclude, VERDICTS, DEFAULT_ATTRIBUTION_WINDOW } from './attribution.mjs';

// ---- v0.2.0：SARIF 导出 ----
export {
  buildSarif,
  buildRules,
  auditToFindings,
  serializeSarif,
  SARIF_VERSION,
  SARIF_SCHEMA,
} from './sarif.mjs';

// ---- v0.2.0：策略锁 ----
export {
  policyFingerprint,
  canonicalizePolicy,
  buildLock,
  verifyLock,
  detectRelaxation,
} from './policylock.mjs';
