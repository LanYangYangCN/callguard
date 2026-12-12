/**
 * 网关核心：在 JSON-RPC 边界上拦截 MCP tools/call。
 *
 * 拓扑：
 *
 *   MCP Client ──stdin/stdout──▶ CallGuard ──stdin/stdout──▶ MCP Server
 *
 * CallGuard 逐行读取客户端发来的 JSON-RPC 消息，对 tools/call 做决策：
 *   allow → 注入密钥、脱敏审计后转发
 *   deny  → 直接给客户端回一个 JSON-RPC error，请求根本不会到达服务端
 *   ask   → 在 /dev/tty 上等人工确认
 */

import { spawn } from 'node:child_process';
import readline from 'node:readline';
import { decide } from './decide.mjs';
import { injectSecrets, findPlaceholders } from './secrets.mjs';
import { compileRedact } from './redact.mjs';
import { Budget } from './budget.mjs';
import { AuditLog } from './audit.mjs';
import { createLogger } from './logger.mjs';
import { createConfirmer } from './prompt.mjs';
import { extractSignals, groupIntents, summarizeSignals } from './signals.mjs';
import { TaintLedger, conclude, VERDICTS } from './attribution.mjs';
import {
  isRequest,
  isResponse,
  parseLine,
  denialError,
  budgetError,
  jsonRpcError,
  extractText,
  textResult,
  ERR_POLICY,
} from './msg.mjs';

/**
 * @param {object} opts
 * @param {object} opts.policy 归一化后的策略
 * @param {string} opts.workspace 工作区绝对路径
 * @param {AuditLog} [opts.audit]
 * @param {Budget} [opts.budget]
 * @param {Function} [opts.confirm] (question) => Promise<boolean>
 * @param {boolean} [opts.dryRun] 只评估不拦截
 * @param {object} [opts.logger]
 */
export function createGateway(opts) {
  const {
    policy,
    workspace,
    audit = new AuditLog({ path: null }),
    budget = new Budget(policy.budget),
    confirm = async () => false,
    dryRun = false,
    logger = createLogger({ level: 'info' }),
    redact: providedRedact,
  } = opts;

  const pending = new Map(); // rpcId -> { method, tool, startedAt }
  const stats = { forwarded: 0, denied: 0, asked: 0, errors: 0, redactedHits: 0, attributed: 0, suspicious: 0 };

  // 注入污点账本：v0.2.0 新增
  const injectionEnabled = policy.injection?.enabled === true;
  const taints = new TaintLedger({ window: policy.injection?.attributionWindow ?? 3 });

  const redact =
    providedRedact ??
    compileRedact(policy.redact, {
      extraValues: Object.entries(policy.secrets ?? {}).map(([name]) => ({ name: `secret:${name}`, value: undefined })),
    });

  /** 出站：把 Agent 提供的参数脱敏（仅用于审计与日志，不影响转发内容）。 */
  function redactArgsForAudit(args) {
    if (!redact.shouldRedactArgs) return { args, hits: [] };
    const r = redact.redactDeep(args);
    return { args: r.value, hits: r.hits };
  }

  function send(obj) {
    try {
      process.stdout.write(`${JSON.stringify(obj)}\n`);
    } catch (err) {
      logger.error('写客户端失败', { error: String(err) });
    }
  }

  function sendRaw(line) {
    try {
      process.stdout.write(`${line}\n`);
    } catch {
      /* ignore */
    }
  }

  async function handleToolCall(rpc) {
    const tool = rpc.params?.name ?? '(unnamed)';
    const rawArgs = rpc.params?.arguments ?? {};
    const started = Date.now();

    const decision = decide({ policy, tool, args: rawArgs, workspace });
    const argsBytes = Buffer.byteLength(JSON.stringify(rawArgs), 'utf8');

    // 1) 预算前置检查
    const budgetCheck = budget.check(tool, argsBytes);
    if (!budgetCheck.ok) {
      stats.errors += 1;
      audit.record({
        tool,
        decision: 'budget_exceeded',
        reason: budgetCheck.reason,
        args: audit.includeArgs ? redactArgsForAudit(rawArgs).args : undefined,
        durationMs: Date.now() - started,
        budget: budget.snapshot(),
      });
      send(budgetError(rpc.id, { tool, reason: budgetCheck.reason }));
      return;
    }

    // 1.5) 注入归因判定（v0.2.0）
    //     止损点在"采纳"：响应早前已放行，这里判断**本次调用**是否是被污染响应诱导的。
    //     只有 ATTRIBUTED（行为型证据）才阻断；SUSPICIOUS（声明型证据）不阻断。
    let attribution = null;
    if (injectionEnabled && taints.activeCount() > 0) {
      attribution = taints.attribute({ tool, args: rawArgs });
      taints.advance();
      if (attribution.verdict === VERDICTS.ATTRIBUTED) {
        stats.attributed += 1;
        const injAction = policy.injection?.action ?? 'deny';
        if (injAction !== 'log') {
          stats.denied += 1;
          audit.record({
            tool,
            decision: 'deny',
            reason: `注入归因成立：${attribution.reasons.join('；')}`,
            rule: 'injection-attributed',
            violations: [{ kind: 'injection.attributed', detail: attribution.reasons.join('；') }],
            args: audit.includeArgs ? redactArgsForAudit(rawArgs).args : undefined,
            durationMs: Date.now() - started,
            injection: {
              verdict: VERDICTS.ATTRIBUTED,
              evidence: attribution.reasons.join('；'),
              evidenceClass: 'behavioral',
              matches: attribution.matches,
              taints: attribution.taints,
            },
            budget: budget.snapshot(),
          });
          if (!dryRun) {
            send(
              denialError(rpc.id, {
                tool,
                reason: `注入归因成立：${attribution.reasons.join('；')}`,
                rule: 'injection-attributed',
                violations: [{ kind: 'injection.attributed', detail: attribution.reasons.join('；') }],
              }),
            );
            return;
          }
          logger.warn('dry-run：本次调用因注入归因本会被拒绝', {
            tool,
            reason: attribution.reasons.join('；'),
          });
        }
      }
    }

    // 2) 人工确认
    let approved = null;
    if (decision.action === 'ask') {
      if (dryRun) {
        approved = true;
      } else {
        const question =
          `[callguard] 是否允许工具 ${tool} 的调用？\n` +
          `  原因: ${decision.reason}\n` +
          `  参数: ${safePreview(rawArgs)}\n` +
          `  允许 [y] / 拒绝 [n] > `;
        approved = await confirm(question);
        stats.asked += 1;
        if (!approved) {
          stats.denied += 1;
          audit.record({
            tool,
            decision: 'ask',
            approved: false,
            reason: `${decision.reason}；人工拒绝`,
            rule: decision.rule,
            args: audit.includeArgs ? redactArgsForAudit(rawArgs).args : undefined,
            durationMs: Date.now() - started,
            budget: budget.snapshot(),
          });
          send(denialError(rpc.id, { tool, reason: '人工拒绝', rule: decision.rule }));
          return;
        }
      }
    }

    // 3) 拒绝（dry-run 只记录不拦截）
    if (decision.action === 'deny') {
      if (!dryRun) {
        stats.denied += 1;
        audit.record({
          tool,
          decision: 'deny',
          reason: decision.reason,
          rule: decision.rule,
          violations: decision.violations,
          args: audit.includeArgs ? redactArgsForAudit(rawArgs).args : undefined,
          durationMs: Date.now() - started,
          budget: budget.snapshot(),
        });
        send(denialError(rpc.id, { tool, reason: decision.reason, rule: decision.rule, violations: decision.violations }));
        return;
      }
      logger.warn('dry-run：本次调用本会被拒绝', { tool, reason: decision.reason });
    }

    // 4) 密钥注入（Agent 侧只见过占位符）
    let forwardedArgs = rawArgs;
    let resolvedSecrets = [];
    const needed = findPlaceholders(rawArgs);
    if (needed.length > 0) {
      try {
        const injected = injectSecrets(rawArgs, policy.secrets, { baseDir: policy.secretsBaseDir });
        forwardedArgs = injected.value;
        resolvedSecrets = injected.resolved;
        // 把注入进去的真实值登记进脱敏规则，避免它出现在返回内容里
        for (const s of injected.resolved) redact.addLiteral(`secret:${s.name}`, s.value);
      } catch (err) {
        stats.errors += 1;
        audit.record({
          tool,
          decision: 'error',
          reason: `密钥解析失败: ${err.message}`,
          args: audit.includeArgs ? redactArgsForAudit(rawArgs).args : undefined,
          durationMs: Date.now() - started,
        });
        send(jsonRpcError(rpc.id, ERR_POLICY, `CallGuard 密钥解析失败: ${err.message}`));
        return;
      }
    }

    // 5) 审计用的脱敏参数 + 转发
    const audited = redactArgsForAudit(rawArgs);
    stats.redactedHits += audited.hits.length;

    pending.set(rpc.id, {
      method: 'tools/call',
      tool,
      startedAt: started,
      decision,
      approved,
      dryRunDenied: dryRun && decision.action === 'deny',
      auditedArgs: audited.args,
      redactionHits: audited.hits,
      resolvedSecrets: resolvedSecrets.map((s) => s.name),
    });

    budget.countCall();
    stats.forwarded += 1;

    const outbound = { ...rpc, params: { ...rpc.params, arguments: forwardedArgs } };
    writeToServer(outbound);
  }

  function writeToServer(obj) {
    try {
      serverStdin?.write(`${JSON.stringify(obj)}\n`);
    } catch (err) {
      logger.error('写服务端失败', { error: String(err) });
    }
  }

  /** 处理服务端返回。 */
  function handleServerMessage(m) {
    if (isResponse(m) && pending.has(m.id)) {
      const info = pending.get(m.id);
      pending.delete(m.id);

      if (info.method === 'tools/call') {
        const processed = processToolResult(m, info);
        send(processed);
        return;
      }
      if (info.method === 'tools/list') {
        send(filterToolList(m));
        return;
      }
    }
    send(m);
  }

  function processToolResult(m, info) {
    const toolRule = policy.tools?.[info.tool] ?? null;
    let result = m.result;
    let hits = [];

    if (redact.shouldRedactResult && result !== undefined) {
      const r = redact.redactDeep(result);
      result = r.value;
      hits = r.hits;
      stats.redactedHits += hits.length;
    }

    let bytes = result === undefined ? 0 : Buffer.byteLength(JSON.stringify(result), 'utf8');
    let truncated = false;
    const limit = toolRule?.maxResultBytes ?? budget.limits.maxResultBytes;
    if (limit !== null && limit !== undefined && bytes > limit) {
      const text = extractText(result);
      const cut = safeCut(text, limit);
      const marker = `\n\n[CallGuard 截断：原始 ${bytes} 字节，保留 ${limit} 字节]`;
      result = textResult(cut + marker, result?.isError === true);
      bytes = Buffer.byteLength(JSON.stringify(result), 'utf8');
      truncated = true;
    }
    budget.accountResult(bytes);

    // 响应侧注入信号提取（v0.2.0）
    //     关键：响应**照常放行**——止损点在"采纳"而非"投递"，
    //     避免误报让工具直接不可用。这里只把信号转成污点。
    let injection = null;
    if (injectionEnabled && result !== undefined) {
      const text = extractText(result);
      if (text) {
        const sig = extractSignals(text, {
          enableEncoding: policy.injection?.layers?.L1 !== false,
          enableStructure: policy.injection?.layers?.L2 !== false,
          enablePosition: policy.injection?.layers?.L3 !== false,
          maxDepth: policy.injection?.maxDepth ?? 2,
        });
        if (sig.signals.length > 0) {
          const summary = summarizeSignals(sig);
          // 归因只用**被信号锚定**的意图：整篇响应里的普通链接不能变成可归因目标，
          // 否则 Agent 访问一个正常链接就被判成"注入生效"。
          const intents = groupIntents(sig.anchoredIntents ?? sig.intents, { anchoredOnly: true });
          const allIntents = groupIntents(sig.intents);
          taints.add({ tool: info.tool, summary, intents, allIntents, excerpt: text.slice(0, 200) });
          stats.suspicious += 1;
          injection = {
            verdict: VERDICTS.SUSPICIOUS,
            evidence: `检测到 ${summary.count} 处注入信号（${Object.entries(summary.layers).filter(([, v]) => v > 0).map(([k, v]) => `${k}:${v}`).join(' ')}），等待后续调用验证是否生效`,
            evidenceClass: 'declarative',
            signals: summary,
            intents: summary.intents,
          };
        }
      }
    }

    audit.record({
      tool: info.tool,
      decision: info.dryRunDenied ? 'would_deny' : info.decision.action === 'ask' ? 'ask' : 'allow',
      approved: info.approved,
      reason: info.decision.reason,
      rule: info.decision.rule,
      violations: info.decision.violations,
      notes: info.decision.notes,
      args: audit.includeArgs ? info.auditedArgs : undefined,
      redactions: { count: hits.length, hits: summarize(hits) },
      resultBytes: bytes,
      truncated,
      durationMs: Date.now() - info.startedAt,
      secrets: info.resolvedSecrets,
      injection: injection ?? undefined,
      budget: budget.snapshot(),
    });

    if (m.error) {
      if (redact.shouldRedactResult && typeof m.error.message === 'string') {
        const r = redact.redactString(m.error.message);
        hits = [...hits, ...r.hits];
        return { jsonrpc: '2.0', id: m.id, error: { ...m.error, message: r.text } };
      }
      return m;
    }
    return { jsonrpc: '2.0', id: m.id, result };
  }

  /** tools/list 里把被隐藏的工具摘掉。 */
  function filterToolList(m) {
    if (!m.result || !Array.isArray(m.result.tools)) return m;
    const visible = m.result.tools.filter((t) => {
      const rule = policy.tools?.[t?.name];
      return !(rule?.hide && (rule.action === 'deny' || rule.action === null));
    });
    return { ...m, result: { ...m.result, tools: visible } };
  }

  /** 客户端消息入口。 */
  async function handleClientMessage(m) {
    if (isRequest(m) && m.method === 'tools/call') {
      await handleToolCall(m);
      return;
    }
    if (isRequest(m) && m.method === 'tools/list') {
      pending.set(m.id, { method: 'tools/list', startedAt: Date.now() });
    }
    writeToServer(m);
  }

  let serverStdin = null;

  function onClientLine(line) {
    const m = parseLine(line);
    if (!m) {
      // 非 JSON 行原样透传（部分服务端会打印横幅）
      logger.debug('透传非 JSON 行', { line: line.slice(0, 80) });
      try {
        serverStdin?.write(`${line}\n`);
      } catch {
        /* ignore */
      }
      return;
    }
    queue = queue.then(() => handleClientMessage(m)).catch((err) => {
      logger.error('处理客户端消息失败', { error: String(err) });
      send(jsonRpcError(m.id, ERR_POLICY, `CallGuard 内部错误: ${err.message}`));
    });
  }

  let queue = Promise.resolve();

  function onServerLine(line) {
    const m = parseLine(line);
    if (!m) {
      sendRaw(line);
      return;
    }
    handleServerMessage(m);
  }

  return {
    stats,
    pending,
    taints,
    onClientLine,
    onServerLine,
    attachServer(stdin) {
      serverStdin = stdin;
    },
    flush: () => queue,
  };
}

/**
 * 启动网关：拉起 MCP Server 子进程并接管两端的 stdio。
 */
export async function runGateway({
  command,
  args = [],
  policy,
  workspace,
  auditFile,
  auditOptions = {},
  dryRun = false,
  autoApprove = false,
  logLevel = 'info',
  logJson = false,
  env = process.env,
}) {
  const logger = createLogger({ level: logLevel, json: logJson });
  const audit = new AuditLog({ path: auditFile ?? null, ...auditOptions });
  const budget = new Budget(policy.budget);
  const confirm = createConfirmer({ assumeYes: autoApprove });

  const gateway = createGateway({ policy, workspace, audit, budget, confirm, dryRun, logger });

  const child = spawn(command, args, {
    stdio: ['pipe', 'pipe', 'pipe'],
    env,
  });
  gateway.attachServer(child.stdin);

  child.stderr.on('data', (buf) => {
    const text = buf.toString();
    process.stderr.write(`[server] ${text}`);
  });

  const serverRl = readline.createInterface({ input: child.stdout });
  serverRl.on('line', (line) => gateway.onServerLine(line));

  const clientRl = readline.createInterface({ input: process.stdin });
  clientRl.on('line', (line) => gateway.onClientLine(line));

  const exitPromise = new Promise((resolve) => {
    child.on('exit', (code, signal) => {
      clientRl.close();
      resolve({ code: code ?? 0, signal });
    });
    clientRl.on('close', () => {
      try {
        child.stdin.end();
      } catch {
        /* ignore */
      }
    });
  });

  const { code, signal } = await exitPromise;
  await gateway.flush();
  return { code, signal, stats: gateway.stats };
}

function safePreview(args, max = 240) {
  let text;
  try {
    text = JSON.stringify(args);
  } catch {
    text = String(args);
  }
  return text.length > max ? `${text.slice(0, max)}…` : text;
}

function safeCut(text, limit) {
  const buf = Buffer.from(text, 'utf8');
  let cut = buf.subarray(0, limit).toString('utf8');
  if (cut.endsWith('\uFFFD')) cut = cut.slice(0, -1);
  return cut;
}

function summarize(hits) {
  const map = new Map();
  for (const h of hits) map.set(h.name, (map.get(h.name) ?? 0) + h.count);
  return [...map.entries()].map(([name, count]) => ({ name, count }));
}
