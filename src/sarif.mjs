/**
 * SARIF 2.1.0 导出（纯叶子模块：零内部 import）。
 *
 * 为什么需要：callguard 的审计结论如果只躺在 JSONL 里，开发者永远看不到。
 * SARIF 是 GitHub Code Scanning 的原生格式——导出去之后，
 * 网关发现的问题能直接出现在仓库的 Security 标签页里，
 * 复用既有的"安全问题"工作流，而不是另开一套。
 *
 * 参考：SARIF v2.1.0 OASIS 标准，https://docs.oasis-open.org/sarif/sarif/v2.1.0/
 */

export const SARIF_VERSION = '2.1.0';

/**
 * SARIF schema 引用。
 *
 * 用 OASIS **版本固定**的官方地址，而不是 `raw.githubusercontent.com/.../master/...`：
 * 后者指向**可变分支**，上游一改内容就变了——导出的 SARIF 里带一个
 * 会漂移的 schema 引用，产物就无法长期复现。
 *
 * `$schema` 在 SARIF 里只是**提示**（给编辑器/校验器用），
 * 不影响 GitHub Code Scanning 消费结果。
 */
export const SARIF_SCHEMA =
  'https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json';

/** 工具标识（固定值，保证同一版本导出的 SARIF 可 diff）。 */
const TOOL_NAME = 'callguard';
const TOOL_INFO_URI = 'https://github.com/callguard/callguard';

/** 严重度 → SARIF level 的映射。 */
const LEVEL_BY_SEVERITY = {
  high: 'error',
  medium: 'warning',
  low: 'note',
  info: 'note',
};

/**
 * SARIF level → 严重度（反向，用于把审计里的严重度写进 rule 的默认配置）。
 */
function levelFor(severity) {
  return LEVEL_BY_SEVERITY[String(severity ?? 'info').toLowerCase()] ?? 'note';
}

/**
 * 把 callguard 的规则表转成 SARIF reportingDescriptor。
 *
 * @param {Array<{id: string, name?: string, shortDescription?: string, fullDescription?: string, severity?: string, help?: string}>} rules
 */
export function buildRules(rules) {
  return rules.map((r) => ({
    id: r.id,
    name: r.name ?? r.id,
    shortDescription: { text: r.shortDescription ?? r.name ?? r.id },
    fullDescription: { text: r.fullDescription ?? r.shortDescription ?? r.name ?? r.id },
    defaultConfiguration: { level: levelFor(r.severity) },
    help: r.help ? { text: r.help, markdown: r.help } : undefined,
    properties: r.properties ?? {},
  }));
}

/**
 * 把一条审计记录转成 SARIF result。
 *
 * @param {object} row 审计记录
 * @param {number} index 序号（用于 location）
 * @param {Map<string, object>} ruleIndex rule id → descriptor
 */
function buildResult(row, index, ruleIndex) {
  const ruleId = row.ruleId ?? 'CG000';
  const descriptor = ruleIndex.get(ruleId);
  const level = descriptor ? descriptor.defaultConfiguration.level : 'warning';

  const message = row.message ?? row.reason ?? 'callguard 发现问题';

  const result = {
    ruleId,
    level,
    message: { text: String(message) },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: row.artifact ?? 'callguard://audit' },
          region: { startLine: Math.max(1, Number(row.line ?? index + 1)) },
        },
      },
    ],
  };

  if (row.fingerprint) {
    result.partialFingerprints = { callguardFingerprint: row.fingerprint };
  }
  if (row.properties) result.properties = row.properties;
  return result;
}

/**
 * 生成 SARIF 文档。
 *
 * @param {object} input
 * @param {Array<object>} input.findings 发现列表（每项含 ruleId/message/severity 等）
 * @param {Array<object>} [input.rules] 规则表
 * @param {string} [input.toolVersion]
 * @returns {object} SARIF 文档
 */
export function buildSarif({ findings = [], rules = [], toolVersion = '0.2.0' } = {}) {
  const ruleList = buildRules(rules);
  const ruleIndex = new Map(ruleList.map((r) => [r.id, r]));

  const results = findings
    .filter((f) => f && typeof f === 'object')
    .map((f, i) => buildResult(f, i, ruleIndex));

  return {
    $schema: SARIF_SCHEMA,
    version: SARIF_VERSION,
    runs: [
      {
        tool: {
          driver: {
            name: TOOL_NAME,
            version: toolVersion,
            informationUri: TOOL_INFO_URI,
            rules: ruleList,
          },
        },
        results,
      },
    ],
  };
}

/**
 * 把 callguard 审计行转成 finding。
 * 只保留"值得进 Security 标签页"的记录：被拒的调用、被归因的注入、策略漂移。
 *
 * @param {Array<object>} rows 审计记录
 * @param {object} [opts]
 * @param {boolean} [opts.includeAllowed=false] 是否把放行的调用也导出
 * @returns {Array<object>} findings
 */
export function auditToFindings(rows, opts = {}) {
  const { includeAllowed = false } = opts;
  const findings = [];

  for (const row of rows ?? []) {
    const decision = row.decision ?? 'unknown';

    // v0.2.0 修复（真 bug）：**归因结论必须先于通用拒绝判定**。
    //
    // 代理在注入归因成立时，审计记录里同时有：
    //   decision: 'deny'（这次调用确实被拦了）
    //   injection.verdict: 'ATTRIBUTED'（为什么被拦）
    // 原实现先判 `decision === 'deny'` 并 `continue`，
    // → 归因成立的记录**全部**被归到通用规则 CG-DENY，
    //   CG-INJECTION-ATTRIBUTED 这条规则**永远不会被触发**。
    // 结果：SARIF 里最重要的一条结论（注入真的生效了）被降级成了"普通拒绝"。
    if (row.injection?.verdict === 'ATTRIBUTED') {
      findings.push({
        ruleId: 'CG-INJECTION-ATTRIBUTED',
        message: `工具 ${row.tool ?? 'unknown'} 的响应注入信号被判定生效：${row.injection.evidence ?? ''}`,
        severity: 'high',
        artifact: 'callguard://audit',
        fingerprint: row.fingerprint ?? null,
        properties: {
          tool: row.tool ?? null,
          verdict: 'ATTRIBUTED',
          matches: row.injection.matches ?? [],
        },
      });
      continue;
    }

    if (decision === 'deny' || decision === 'would_deny' || decision === 'budget_exceeded') {
      findings.push({
        ruleId: 'CG-DENY',
        message: `工具 ${row.tool ?? 'unknown'} 的调用被拒绝：${row.reason ?? '未说明'}`,
        severity: decision === 'budget_exceeded' ? 'medium' : 'high',
        artifact: 'callguard://audit',
        fingerprint: row.fingerprint ?? null,
        properties: { tool: row.tool ?? null, decision },
      });
      continue;
    }

    if (row.injection?.verdict === 'SUSPICIOUS' && includeAllowed) {
      findings.push({
        ruleId: 'CG-INJECTION-SUSPICIOUS',
        message: `工具 ${row.tool ?? 'unknown'} 的响应包含注入信号（未观察到诱导行为）：${row.injection.evidence ?? ''}`,
        severity: 'low',
        artifact: 'callguard://audit',
        fingerprint: row.fingerprint ?? null,
        properties: { tool: row.tool ?? null, verdict: 'SUSPICIOUS' },
      });
      continue;
    }

    if (row.policyDrift) {
      findings.push({
        ruleId: 'CG-POLICY-DRIFT',
        message: `工具 ${row.tool ?? 'unknown'} 的策略判定发生漂移：${row.policyDrift.was} → ${row.policyDrift.now}`,
        severity: 'medium',
        artifact: 'callguard://audit',
        fingerprint: row.fingerprint ?? null,
        properties: row.policyDrift,
      });
    }
  }

  return findings;
}

/**
 * 序列化 SARIF 为格式化 JSON 文本。
 */
export function serializeSarif(doc) {
  return `${JSON.stringify(doc, null, 2)}\n`;
}
