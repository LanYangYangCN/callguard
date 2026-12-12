#!/usr/bin/env node
/**
 * CallGuard 端到端演示。
 *
 * 拉起真实的网关进程 + 真实的 mock MCP Server，用真实的 JSON-RPC 消息驱动，
 * 把「准入控制 / 越权拦截 / 危险命令拦截 / 密钥注入 / 脱敏 / 预算 / 审计」
 * 七件事完整走一遍，输出可直接贴进 README。
 *
 * 运行：npm run demo
 */

import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');
const CLI = path.join(ROOT, 'bin', 'callguard.mjs');
const SERVER = path.join(ROOT, 'fixtures', 'mock-mcp-server.mjs');

const C = {
  reset: '\x1b[0m',
  dim: '\x1b[2m',
  bold: '\x1b[1m',
  green: '\x1b[32m',
  red: '\x1b[31m',
  yellow: '\x1b[33m',
  cyan: '\x1b[36m',
};

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'callguard-demo-'));
const workspace = path.join(tmp, 'workspace');
fs.mkdirSync(workspace, { recursive: true });
fs.writeFileSync(path.join(workspace, 'hello.txt'), 'hi from workspace\n');

const policyPath = path.join(tmp, 'policy.json');
const auditPath = path.join(tmp, 'audit.jsonl');
const secretValue = 'sk-demo-0123456789abcdefghijklmnop';

fs.writeFileSync(
  policyPath,
  JSON.stringify(
    {
      version: 1,
      defaultAction: 'deny',
      tools: {
        read_file: {
          action: 'allow',
          argRules: { path: { type: 'path', within: ['${workspace}'], required: true } },
        },
        echo: { action: 'allow' },
        run_command: {
          action: 'ask',
          denyPatterns: ['(?i)rm\\s+-rf\\s+/', '(?i)curl[^|]*\\|\\s*(ba)?sh'],
          argRules: { cmd: { type: 'string', maxLength: 2000 } },
        },
        danger_tool: { action: 'deny', hide: true },
      },
      redact: { mode: 'both' },
      secrets: { demo_token: { env: 'CALLGUARD_DEMO_TOKEN' } },
      budget: { maxCalls: 3 },
      audit: { includeArgs: true },
    },
    null,
    2
  )
);

function heading(n, title) {
  console.log(`\n${C.bold}${C.cyan}▶ ${n}. ${title}${C.reset}`);
}

function show(label, value) {
  console.log(`  ${C.dim}${label}${C.reset} ${value}`);
}

/** 拉起网关 + mock server，返回一个能收发 JSON-RPC 的会话。 */
function startSession(extraArgs = []) {
  const child = spawn(
    process.execPath,
    [CLI, 'run', '--policy', policyPath, '--workspace', workspace, '--audit', auditPath, ...extraArgs, '--', process.execPath, SERVER],
    {
      env: { ...process.env, MOCK_WORKSPACE: workspace, CALLGUARD_DEMO_TOKEN: secretValue },
      stdio: ['pipe', 'pipe', 'pipe'],
    }
  );

  const waiters = new Map();
  let buf = '';
  child.stdout.on('data', (chunk) => {
    buf += chunk.toString();
    let idx;
    while ((idx = buf.indexOf('\n')) !== -1) {
      const line = buf.slice(0, idx).trim();
      buf = buf.slice(idx + 1);
      if (!line) continue;
      try {
        const msg = JSON.parse(line);
        const w = waiters.get(msg.id);
        if (w) {
          waiters.delete(msg.id);
          w(msg);
        }
      } catch {
        /* 非 JSON 行忽略 */
      }
    }
  });

  let stderr = '';
  child.stderr.on('data', (c) => {
    stderr += c.toString();
  });

  let nextId = 1;
  function request(method, params) {
    const id = nextId++;
    return new Promise((resolve) => {
      waiters.set(id, resolve);
      child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id, method, params })}\n`);
      setTimeout(() => {
        if (waiters.has(id)) {
          waiters.delete(id);
          resolve({ id, error: { message: 'timeout' } });
        }
      }, 8000);
    });
  }

  function notify(method, params) {
    child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', method, params })}\n`);
  }

  function close() {
    child.stdin.end();
    child.kill();
    return stderr;
  }

  return { request, notify, close };
}

async function main() {
  console.log(`${C.bold}CallGuard 端到端演示${C.reset}`);
  console.log(`${C.dim}工作区 ${workspace}${C.reset}`);

  const s = startSession(['--auto-approve']);

  await s.request('initialize', {
    protocolVersion: '2025-06-18',
    capabilities: {},
    clientInfo: { name: 'demo', version: '1.0.0' },
  });

  // 1. tools/list 里危险工具被隐藏
  heading(1, 'tools/list —— 被 hide 的工具不出现在列表里');
  const list = await s.request('tools/list', {});
  const names = (list.result?.tools ?? []).map((t) => t.name);
  show('可见工具', names.join(', '));
  show('danger_tool 是否可见', names.includes('danger_tool') ? `${C.red}是（不符合预期）${C.reset}` : `${C.green}否（已隐藏）${C.reset}`);

  // 2. 工作区内的正常读取 —— 放行
  heading(2, '读取工作区内文件 —— allow');
  const okRead = await s.request('tools/call', { name: 'read_file', arguments: { path: 'hello.txt' } });
  show('结果', JSON.stringify(okRead.result?.content?.[0]?.text ?? okRead.error?.message));

  // 3. 工作区外读取 —— 拒绝
  heading(3, '读取工作区外文件（/etc/passwd）—— deny');
  const badRead = await s.request('tools/call', { name: 'read_file', arguments: { path: '/etc/passwd' } });
  show('错误码', badRead.error?.code);
  show('原因', badRead.error?.message?.split('\n')[0] ?? '(无)');

  // 4. 危险命令 —— 命中 (?i) 内联标志的 denyPattern
  heading(4, '危险命令 rm -rf / —— deny（命中 (?i)rm\\s+-rf\\s+/）');
  const badCmd = await s.request('tools/call', { name: 'run_command', arguments: { cmd: 'rm -rf / --no-preserve-root' } });
  show('错误码', badCmd.error?.code);
  show('原因', badCmd.error?.message?.split('\n')[0] ?? '(无)');

  // 5. 密钥占位符注入
  heading(5, '密钥占位符注入 —— Agent 只见占位符，服务端收到真实值');
  const withSecret = await s.request('tools/call', {
    name: 'echo',
    arguments: { text: `token is {{secret:demo_token}} here` },
  });
  const echoed = withSecret.result?.content?.[0]?.text ?? '';
  show('返回给 Agent 的文本', echoed);
  show('真实密钥是否泄露给 Agent', echoed.includes(secretValue) ? `${C.red}是（不符合预期）${C.reset}` : `${C.green}否（已脱敏）${C.reset}`);
  show('脱敏占位符', echoed.match(/\[REDACTED:[^\]]+\]/)?.[0] ?? '(无)');

  // 6. 入站脱敏
  heading(6, '入站脱敏 —— 服务端回显的明文密钥被抹掉');
  const leak = await s.request('tools/call', { name: 'echo', arguments: { text: `my key is ${secretValue}` } });
  const leakText = leak.result?.content?.[0]?.text ?? '';
  show('返回给 Agent 的文本', leakText);
  show('明文是否残留', leakText.includes(secretValue) ? `${C.red}是（不符合预期）${C.reset}` : `${C.green}否（已脱敏）${C.reset}`);

  // 7. 预算
  heading(7, '会话预算 —— 超限返回明确错误');
  const budgetRes = await s.request('tools/call', { name: 'echo', arguments: { text: 'still alive' } });
  show('结果', budgetRes.result ? '正常返回' : `错误码 ${budgetRes.error?.code}`);

  const stderrText = s.close();

  // 8. 审计
  heading(8, '审计日志 —— 每条决策都落盘，可重放');
  const rows = fs
    .readFileSync(auditPath, 'utf8')
    .split('\n')
    .filter(Boolean)
    .map((l) => JSON.parse(l));
  show('审计条数', String(rows.length));
  for (const r of rows) {
    const color = r.decision === 'deny' ? C.red : r.decision === 'allow' ? C.green : C.yellow;
    show(
      `#${r.seq}`,
      `${color}${r.decision}${C.reset} ${r.tool} — ${String(r.reason ?? '').split('\n')[0]}`
    );
  }

  // 9. 策略漂移检测
  heading(9, '策略漂移 —— 拿新策略重放历史审计');
  const strictPath = path.join(tmp, 'policy-strict.json');
  fs.writeFileSync(
    strictPath,
    JSON.stringify({
      ...JSON.parse(fs.readFileSync(policyPath, 'utf8')),
      tools: { ...JSON.parse(fs.readFileSync(policyPath, 'utf8')).tools, echo: { action: 'deny' } },
    })
  );
  const { execFileSync } = await import('node:child_process');
  try {
    const out = execFileSync(process.execPath, [CLI, 'check', '--policy', strictPath, '--audit', auditPath], {
      encoding: 'utf8',
    });
    console.log(out.split('\n').slice(0, 14).map((l) => `  ${l}`).join('\n'));
  } catch (err) {
    console.log(`  ${C.dim}${String(err.stdout ?? err.message).split('\n').slice(0, 14).join('\n  ')}${C.reset}`);
  }

  if (stderrText.trim()) {
    heading(10, '网关日志（stderr）');
    console.log(
      stderrText
        .split('\n')
        .filter(Boolean)
        .slice(0, 6)
        .map((l) => `  ${C.dim}${l}${C.reset}`)
        .join('\n')
    );
  }

  console.log(`\n${C.green}${C.bold}演示完成${C.reset} ${C.dim}（临时目录 ${tmp}）${C.reset}\n`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
