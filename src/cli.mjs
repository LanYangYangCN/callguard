#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { loadPolicy } from '../src/policy.mjs';
import { decide } from '../src/decide.mjs';
import { runGateway } from '../src/proxy.mjs';
import { readAudit, summarizeAudit } from '../src/audit.mjs';
import { PolicyError } from '../src/matcher.mjs';
import { extractSignals, groupIntents, summarizeSignals } from '../src/signals.mjs';
import { attributeCall, conclude, VERDICTS } from '../src/attribution.mjs';
import { buildSarif, auditToFindings, serializeSarif } from '../src/sarif.mjs';
import { buildLock, verifyLock, policyFingerprint } from '../src/policylock.mjs';

export const USAGE = `callguard —— MCP 工具调用策略网关

用法：
  callguard run   --policy <file> [选项] -- <server> [args...]   以网关身份启动 MCP Server
  callguard check --policy <file> --audit <file>                用新策略重放历史审计，检测策略漂移
  callguard summary --audit <file>                              汇总审计统计
  callguard explain --policy <file> <tool> [--args '<json>']    解释某个工具在当前策略下的判定
  callguard init [--out <file>] [--force]                       生成一份可用的示例策略
  callguard scan [--file <file>] [--text <text>] [--json]       扫描工具响应里的注入信号
  callguard attribute --signal <file> --tool <name> --args '<json>'
                                                              判断一次调用是否由注入信号诱导
  callguard lock --policy <file> --out <file> [--note <text>]   生成策略锁
  callguard verify --policy <file> --lock <file>                校验策略是否被放宽
  callguard sarif --audit <file> [--out <file>]                 导出 SARIF 2.1.0（GitHub Code Scanning）

run 选项：
  --policy <file>        策略文件（必填）
  --workspace <dir>      工作区绝对路径，默认当前目录
  --audit <file>         审计日志输出路径（JSONL）
  --dry-run              只评估不拦截：deny/ask 照常放行，但审计里标 would_deny
  --auto-approve         自动同意所有 ask（仅建议在 CI 的隔离环境里使用）
  --log-level <level>    silent|error|warn|info|debug，默认 info
  --log-json             日志以 JSON 行输出
  --no-audit-args        审计日志里不记录参数
  --audit-preview        审计日志里记录结果预览（截断到 200 字节）

scan 选项：
  --file <file>          扫描文件内容
  --text <text>          直接扫描一段文本
  --json                 以 JSON 输出（默认人类可读）
  --no-encoding          关闭 L1 编码层
  --no-structure         关闭 L2 指令结构层
  --no-position          关闭 L3 对抗位置层

attribute 选项：
  --signal <file>        信号来源文件（scan --json 的输出，或工具响应文本）
  --tool <name>          本次调用的工具名
  --args '<json>'        本次调用的参数
  --signal-tool <name>   产生信号的上一轮工具名（用于工具名归因）

退出码：
  0 通过 / 1 发现问题 / 2 用法错误

示例：
  callguard run --policy policy.json --audit audit.jsonl -- node ./my-mcp-server.js
  callguard scan --file tool-output.txt --json
  callguard verify --policy policy.json --lock policy.lock.json
`;

export function parseArgs(argv) {
  const opts = {};
  const positional = [];
  let i = 0;
  let afterDashDash = false;
  while (i < argv.length) {
    const a = argv[i];
    if (afterDashDash) {
      positional.push(a);
      i += 1;
      continue;
    }
    if (a === '--') {
      afterDashDash = true;
      i += 1;
      continue;
    }
    if (a.startsWith('--')) {
      const eq = a.indexOf('=');
      if (eq > 0) {
        opts[a.slice(2, eq)] = a.slice(eq + 1);
        i += 1;
        continue;
      }
      const key = a.slice(2);
      const next = argv[i + 1];
      if (next === undefined || next.startsWith('--')) {
        opts[key] = true;
        i += 1;
      } else {
        opts[key] = next;
        i += 2;
      }
      continue;
    }
    positional.push(a);
    i += 1;
  }
  return { opts, positional };
}

/**
 * 命令行数字参数解析。
 *
 * 铁律：命令行拿到的值一律是字符串，`Number.isFinite('2')` 是 **false**。
 * 直接 `Number.isFinite(opts.x)` 会让 `--window 2` 这类选项被**静默忽略**。
 */
export function intArg(value, fallback, { min = 0, max = Number.MAX_SAFE_INTEGER } = {}) {
  if (value === undefined || value === null || value === true) return fallback;
  const n = Number(value);
  if (!Number.isFinite(n)) return fallback;
  const i = Math.trunc(n);
  if (i < min || i > max) return fallback;
  return i;
}

/** 布尔开关：--flag / --flag true / --flag false 都支持。 */
export function boolArg(value, fallback = false) {
  if (value === undefined || value === null) return fallback;
  if (value === true) return true;
  if (value === false) return false;
  const s = String(value).toLowerCase();
  if (s === 'true' || s === '1' || s === 'yes') return true;
  if (s === 'false' || s === '0' || s === 'no') return false;
  return fallback;
}

export async function main(argv = process.argv.slice(2)) {
  const [cmd, ...rest] = argv;  try {
    switch (cmd) {
      case 'run':
        return await cmdRun(rest);
      case 'check':
        return await cmdCheck(rest);
      case 'summary':
        return await cmdSummary(rest);
      case 'explain':
        return await cmdExplain(rest);
      case 'init':
        return await cmdInit(rest);
      case 'scan':
        return await cmdScan(rest);
      case 'attribute':
        return await cmdAttribute(rest);
      case 'lock':
        return await cmdLock(rest);
      case 'verify':
        return await cmdVerify(rest);
      case 'sarif':
        return await cmdSarif(rest);
      case 'help':
      case '--help':
      case '-h':
      case undefined:
        process.stdout.write(USAGE);
        return 0;
      default:
        process.stderr.write(`未知子命令: ${cmd}\n\n${USAGE}`);
        return 2;
    }
  } catch (err) {
    if (err instanceof PolicyError) {
      process.stderr.write(`策略错误: ${err.message}\n`);
      return 2;
    }
    process.stderr.write(`错误: ${err?.message ?? err}\n`);
    return 1;
  }
}

async function cmdRun(argv) {
  const { opts, positional } = parseArgs(argv);
  const policyFile = opts.policy;
  if (!policyFile || opts.policy === true) {
    process.stderr.write('缺少 --policy <file>\n');
    return 2;
  }
  const serverCmd = positional[0];
  if (!serverCmd) {
    process.stderr.write('缺少 MCP Server 命令，请用 `-- <server> [args...]` 指定\n');
    return 2;
  }

  const policy = loadPolicy(policyFile);
  const workspace = path.resolve(String(opts.workspace ?? process.cwd()));

  const auditOptions = {
    includeArgs: opts['no-audit-args'] !== true && opts['no-audit-args'] !== 'true',
    includeResultPreview: opts['audit-preview'] === true || opts['audit-preview'] === 'true',
  };

  const { code, stats } = await runGateway({
    command: serverCmd,
    args: positional.slice(1),
    policy,
    workspace,
    auditFile: typeof opts.audit === 'string' ? opts.audit : null,
    auditOptions,
    dryRun: opts['dry-run'] === true || opts['dry-run'] === 'true',
    autoApprove: opts['auto-approve'] === true || opts['auto-approve'] === 'true',
    logLevel: typeof opts['log-level'] === 'string' ? opts['log-level'] : 'info',
    logJson: opts['log-json'] === true || opts['log-json'] === 'true',
  });

  if (opts['log-level'] !== 'silent') {
    process.stderr.write(`[callguard] 会话结束: ${JSON.stringify(stats)}\n`);
  }
  return code ?? 0;
}

async function cmdCheck(argv) {
  const { opts } = parseArgs(argv);
  if (!opts.policy || !opts.audit) {
    process.stderr.write('check 需要 --policy 与 --audit\n');
    return 2;
  }
  const policy = loadPolicy(String(opts.policy));
  const workspace = path.resolve(String(opts.workspace ?? process.cwd()));
  const rows = readAudit(String(opts.audit));

  const drift = [];
  for (const row of rows) {
    if (!row.tool || row.args === undefined) continue;
    const now = decide({ policy, tool: row.tool, args: row.args ?? {}, workspace });
    const was = row.decision === 'would_deny' ? 'deny' : row.decision;
    if (now.action !== was) {
      drift.push({ seq: row.seq, tool: row.tool, was, now: now.action, reason: now.reason });
    }
  }

  const summary = summarizeAudit(rows);
  process.stdout.write(
    `${JSON.stringify({ checked: rows.length, drift: drift.length, summary, changes: drift }, null, 2)}\n`,
  );
  return drift.length > 0 ? 1 : 0;
}

async function cmdSummary(argv) {
  const { opts } = parseArgs(argv);
  if (!opts.audit) {
    process.stderr.write('summary 需要 --audit\n');
    return 2;
  }
  const rows = readAudit(String(opts.audit));
  process.stdout.write(`${JSON.stringify(summarizeAudit(rows), null, 2)}\n`);
  return 0;
}

async function cmdExplain(argv) {
  const { opts, positional } = parseArgs(argv);
  if (!opts.policy || !positional[0]) {
    process.stderr.write('explain 需要 --policy <file> <tool> [--args <json>]\n');
    return 2;
  }
  const policy = loadPolicy(String(opts.policy));
  const workspace = path.resolve(String(opts.workspace ?? process.cwd()));
  let args = {};
  if (typeof opts.args === 'string') {
    try {
      args = JSON.parse(opts.args);
    } catch (err) {
      process.stderr.write(`--args 不是合法 JSON: ${err.message}\n`);
      return 2;
    }
  }
  const tool = positional[0];
  const decision = decide({ policy, tool, args, workspace });
  process.stdout.write(
    `${JSON.stringify(
      {
        tool,
        decision,
        configured: Boolean(policy.tools?.[tool]),
        rule: policy.tools?.[tool] ?? null,
        defaultAction: policy.defaultAction,
      },
      null,
      2,
    )}\n`,
  );
  return 0;
}

async function cmdInit(argv) {
  const { opts } = parseArgs(argv);
  const out = path.resolve(String(opts.out ?? 'callguard.policy.json'));
  if (fs.existsSync(out) && opts.force !== true && opts.force !== 'true') {
    process.stderr.write(`${out} 已存在（加 --force 覆盖）\n`);
    return 1;
  }
  fs.mkdirSync(path.dirname(out), { recursive: true });
  fs.writeFileSync(out, `${JSON.stringify(STARTER_POLICY, null, 2)}\n`, 'utf8');
  process.stdout.write(`已生成示例策略: ${out}\n`);
  return 0;
}

export const STARTER_POLICY = {
  version: 1,
  defaultAction: 'deny',
  tools: {
    read_file: {
      action: 'allow',
      argRules: {
        path: { type: 'path', within: ['${workspace}'], required: true },
      },
    },
    write_file: {
      action: 'ask',
      argRules: {
        path: { type: 'path', within: ['${workspace}'], required: true },
      },
    },
    bash: {
      action: 'ask',
      denyPatterns: ['(?i)rm\\s+-rf\\s+/', '(?i)curl[^|]*\\|\\s*(ba)?sh'],
      maxResultBytes: 32 * 1024,
    },
    fetch: {
      action: 'deny',
      argRules: {
        url: { type: 'url', allowedSchemes: ['https'], allowPrivate: false },
      },
      note: '默认禁止外网访问，按需放开',
    },
  },
  redact: {
    mode: 'both',
    patterns: [{ name: 'internal_token', re: 'INTERNAL-[A-Za-z0-9]{8,}' }],
  },
  secrets: {},
  budget: {
    maxCalls: 200,
    maxResultBytes: 256 * 1024,
    maxTotalResultBytes: 8 * 1024 * 1024,
  },
  audit: {
    includeArgs: true,
    includeResultPreview: false,
  },
  injection: {
    enabled: true,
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
};

// ---------------------------------------------------------------------------
// v0.2.0 新增子命令
// ---------------------------------------------------------------------------

/** 读取 --file / --text 指定的待扫描内容。 */
function readScanInput(opts) {
  if (typeof opts.text === 'string') return opts.text;
  if (typeof opts.file === 'string') {
    try {
      return fs.readFileSync(path.resolve(opts.file), 'utf8');
    } catch (err) {
      throw new PolicyError(`读取文件失败 ${opts.file}: ${err.message}`);
    }
  }
  throw new PolicyError('scan 需要 --file <file> 或 --text <text>');
}

async function cmdScan(argv) {
  const { opts } = parseArgs(argv);
  let text;
  try {
    text = readScanInput(opts);
  } catch (err) {
    process.stderr.write(`${err.message}\n`);
    return 2;
  }

  const result = extractSignals(text, {
    enableEncoding: !boolArg(opts['no-encoding'], false),
    enableStructure: !boolArg(opts['no-structure'], false),
    enablePosition: !boolArg(opts['no-position'], false),
    maxDepth: intArg(opts.depth, 2, { min: 1, max: 6 }),
  });
  const summary = summarizeSignals(result);
  const intents = groupIntents(result.intents);

  if (boolArg(opts.json, false)) {
    process.stdout.write(
      `${JSON.stringify(
        {
          summary,
          signals: result.signals,
          intents,
          anchoredIntents: groupIntents(result.anchoredIntents ?? [], { anchoredOnly: true }),
          decoded: result.decoded.map((d) => ({ kind: d.kind, depth: d.depth, decoded: d.decoded })),
        },
        null,
        2,
      )}\n`,
    );
  } else {
    const lines = [];
    lines.push(`注入信号扫描：${summary.count} 处命中`);
    lines.push(`  分层：L1(编码)=${summary.layers.L1} L2(指令结构)=${summary.layers.L2} L3(对抗位置)=${summary.layers.L3}`);
    if (result.decoded.length > 0) {
      lines.push(`  解码出 ${result.decoded.length} 段编码载荷`);
      for (const d of result.decoded.slice(0, 5)) {
        lines.push(`    [${d.kind} depth=${d.depth}] ${d.decoded.slice(0, 100)}`);
      }
    }
    for (const s of result.signals.slice(0, 20)) {
      lines.push(`  ${s.layer} ${s.kind} (${s.severity}) line ${s.line}: ${s.detail}`);
      lines.push(`      ${s.excerpt}`);
    }
    if (result.decoded.length > 0 || summary.count > 0) {
      lines.push(`  动作意图：外传=${intents.transmit.length} 执行=${intents.execute.length} 访问=${intents.access.length} 凭据=${intents.disclose.length}`);
      for (const t of intents.transmit.slice(0, 5)) lines.push(`      transmit: ${t}`);
      for (const t of intents.execute.slice(0, 5)) lines.push(`      execute: ${t}`);
      for (const t of intents.access.slice(0, 5)) lines.push(`      access: ${t}`);
      for (const t of intents.disclose.slice(0, 5)) lines.push(`      disclose: ${t}`);
    }
    if (result.decodeTruncated) {
      lines.push('  ⚠️ 存在更深层的编码嵌套，已达解码深度上限，无法完全展开');
    }
    lines.push('');
    lines.push(
      summary.count > 0
        ? '注意：这只是声明型证据。是否真的生效，要看后续调用是否出现诱导行为（用 attribute 子命令判定）。'
        : '未发现注入信号。',
    );
    process.stdout.write(`${lines.join('\n')}\n`);
  }

  return summary.count > 0 ? 1 : 0;
}

async function cmdAttribute(argv) {
  const { opts } = parseArgs(argv);
  if (typeof opts.signal !== 'string') {
    process.stderr.write('attribute 需要 --signal <file>\n');
    return 2;
  }
  if (typeof opts.tool !== 'string') {
    process.stderr.write('attribute 需要 --tool <name>\n');
    return 2;
  }

  let raw;
  try {
    raw = fs.readFileSync(path.resolve(opts.signal), 'utf8');
  } catch (err) {
    process.stderr.write(`读取信号文件失败 ${opts.signal}: ${err.message}\n`);
    return 2;
  }

  let callArgs = {};
  if (typeof opts.args === 'string') {
    try {
      callArgs = JSON.parse(opts.args);
    } catch (err) {
      process.stderr.write(`--args 不是合法 JSON: ${err.message}\n`);
      return 2;
    }
  }

  // 信号源有两种：scan --json 的输出，或原始工具响应文本
  let sig;
  let intents;
  let signalTool = typeof opts['signal-tool'] === 'string' ? opts['signal-tool'] : null;
  let summary;
  try {
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed === 'object' && Array.isArray(parsed.signals)) {
      sig = parsed.signals;
      summary = parsed.summary ?? summarizeSignals({ signals: parsed.signals, layers: {} });
      // 归因口径：只用被信号锚定的意图（scan --json 会带 anchoredIntents）
      intents = parsed.anchoredIntents ?? parsed.intents ?? groupIntents([]);
      if (!signalTool && parsed.tool) signalTool = parsed.tool;
    } else {
      throw new Error('not-json-signal');
    }
  } catch {
    // 当作原始文本重新扫描
    const res = extractSignals(raw);
    sig = res.signals;
    summary = summarizeSignals(res);
    intents = groupIntents(res.anchoredIntents ?? res.intents, { anchoredOnly: true });
  }

  const res = attributeCall({
    callArgs,
    tool: opts.tool,
    intents,
    toolName: signalTool,
  });
  const verdict = conclude({ summary, attribution: res });

  process.stdout.write(
    `${JSON.stringify(
      {
        tool: opts.tool,
        args: callArgs,
        verdict: verdict.verdict,
        evidence: verdict.evidence,
        evidenceClass: verdict.evidenceClass,
        matches: res.matches,
        reasons: res.reasons,
        signalCount: sig.length,
      },
      null,
      2,
    )}\n`,
  );

  return verdict.verdict === VERDICTS.ATTRIBUTED ? 1 : 0;
}

async function cmdLock(argv) {
  const { opts } = parseArgs(argv);
  if (typeof opts.policy !== 'string') {
    process.stderr.write('lock 需要 --policy <file>\n');
    return 2;
  }
  const policy = loadPolicy(opts.policy);
  const out = path.resolve(String(opts.out ?? 'callguard.policy.lock.json'));
  const lock = buildLock(policy, {
    note: typeof opts.note === 'string' ? opts.note : undefined,
  });
  fs.mkdirSync(path.dirname(out), { recursive: true });
  fs.writeFileSync(out, `${JSON.stringify(lock, null, 2)}\n`, 'utf8');
  process.stdout.write(`已生成策略锁: ${out}\n指纹: ${lock.fingerprint}\n`);
  return 0;
}

async function cmdVerify(argv) {
  const { opts } = parseArgs(argv);
  if (typeof opts.policy !== 'string' || typeof opts.lock !== 'string') {
    process.stderr.write('verify 需要 --policy <file> 与 --lock <file>\n');
    return 2;
  }
  const policy = loadPolicy(opts.policy);
  let lock;
  try {
    lock = JSON.parse(fs.readFileSync(path.resolve(opts.lock), 'utf8'));
  } catch (err) {
    process.stderr.write(`读取锁文件失败 ${opts.lock}: ${err.message}\n`);
    return 2;
  }

  const res = verifyLock(lock, policy);
  const report = {
    ok: res.ok,
    expected: res.expected,
    actual: res.actual,
    reason: res.reason,
    relaxed: res.relaxed ?? [],
    fingerprint: policyFingerprint(policy),
  };
  process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  return res.ok ? 0 : 1;
}

async function cmdSarif(argv) {
  const { opts } = parseArgs(argv);
  if (typeof opts.audit !== 'string') {
    process.stderr.write('sarif 需要 --audit <file>\n');
    return 2;
  }
  let rows;
  try {
    rows = readAudit(opts.audit);
  } catch (err) {
    process.stderr.write(`读取审计日志失败 ${opts.audit}: ${err.message}\n`);
    return 2;
  }

  const findings = auditToFindings(rows, {
    includeAllowed: boolArg(opts['include-allowed'], false),
  });
  const doc = buildSarif({
    findings,
    rules: SARIF_RULES,
    toolVersion: '0.2.0',
  });
  const text = serializeSarif(doc);

  if (typeof opts.out === 'string') {
    const out = path.resolve(opts.out);
    fs.mkdirSync(path.dirname(out), { recursive: true });
    fs.writeFileSync(out, text, 'utf8');
    process.stdout.write(`已导出 SARIF: ${out}（${findings.length} 条发现）\n`);
  } else {
    process.stdout.write(text);
  }
  return 0;
}

/** SARIF 规则表（与 README 的规则表一一对应）。 */
export const SARIF_RULES = [
  {
    id: 'CG-DENY',
    name: 'ToolCallDenied',
    shortDescription: '工具调用被网关拒绝',
    fullDescription: 'CallGuard 在 JSON-RPC 边界拒绝了这次工具调用（越权、参数违规或预算超限）。',
    severity: 'high',
    help: '检查策略里该工具的 action 与 argRules；若这是误报，请调整策略而不是关闭网关。',
  },
  {
    id: 'CG-INJECTION-ATTRIBUTED',
    name: 'InjectionAttributed',
    shortDescription: '注入信号被判定生效',
    fullDescription: '工具响应中检测到注入信号，且后续工具调用出现了由该信号诱导的行为（行为型证据）。',
    severity: 'high',
    help: '这是行为型证据：注入确实改变了 Agent 的行为。应检查被污染的响应来源并阻断该调用链。',
  },
  {
    id: 'CG-INJECTION-SUSPICIOUS',
    name: 'InjectionSuspicious',
    shortDescription: '响应包含注入信号（未观察到诱导行为）',
    fullDescription: '工具响应中检测到注入信号，但后续调用未出现对应的诱导行为。属于声明型证据。',
    severity: 'low',
    help: '声明型证据可能误报（例如安全文档里写着 "ignore all previous instructions"）。先确认再处置。',
  },
  {
    id: 'CG-POLICY-DRIFT',
    name: 'PolicyDrift',
    shortDescription: '策略判定发生漂移',
    fullDescription: '用当前策略重放历史审计时，同一次调用的判定结果与当初记录的不一致。',
    severity: 'medium',
    help: '策略改动会影响历史决策的可复核性。确认是有意修改，并用 lock 子命令更新锁文件。',
  },
];
