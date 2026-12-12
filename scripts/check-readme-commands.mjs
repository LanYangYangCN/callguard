#!/usr/bin/env node
/**
 * README 命令实跑体检 —— 找出「文档里写了、但实际跑不通」的命令。
 *
 * 起因：ctxguard 的 `npm run bench`（README:205 文档化了）因为表头写了
 * `${'语料':<16}` 这种**语法上不存在**的格式写法（JS 模板字面量的 `${}` 里
 * 是表达式，`:` 会被当成三元运算符），报 "Missing } in template expression"。
 * 136 个测试全绿，因为没有任何测试覆盖这个脚本 —— 它从来没被成功执行过。
 *
 * 这就是「README 示例必须真跑一遍复制」铁律的反面案例：
 * **只写不跑，文档就变成了负债。** 本脚本把这件事自动化。
 *
 * ── 四条判定纪律（每一条都来自一次误判） ──────────────────────────
 *
 * 1. **非零退出码 ≠ 失败**。这些工具的契约就是「发现问题 → 退出码 1」，
 *    `vacuous check --policy policy.broken.json` 故意喂坏策略就该退 1。
 *    真正的失败信号是**未捕获异常**（栈回溯 / SyntaxError / 模块找不到）。
 *
 * 2. **输入不存在的命令要单独归类**，不能算失败。README 里的
 *    `node src/cli.mjs audit --log session.jsonl` 里 session.jsonl
 *    是让读者自己准备的示例输入，不是仓库里的文件。
 *
 * 3. **必须在临时副本里跑**。`mcpimpact lock` 会写 lock 文件、
 *    `promptregress baseline` 会写 baseline.json —— 直接在仓库里跑会污染工作区。
 *
 * 4. **退出码要单独取**。`node x.mjs | tail -1; echo $?` 拿到的是 tail 的退出码，
 *    不是被测命令的。这里用 spawnSync 直接拿真实退出码。
 *
 * 用法：
 *   node scripts/check-readme-commands.mjs            # 体检本项目
 *   node scripts/check-readme-commands.mjs a b c      # 体检指定目录
 */

import { readFileSync, existsSync, cpSync, mkdtempSync, rmSync, readdirSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));

/** 长驻 / 交互 / 有副作用的命令名，不盲目跑。 */
const SKIP_WORDS = new Set([
  'serve', 'dev', 'start', 'watch', 'login', 'publish', 'push', 'deploy',
  'install', 'add', 'remove', 'rm', 'uninstall', 'link',
  // 体检脚本自己：放进 README 会被复制到临时目录再跑一遍 → 无限递归
  'check:readme',
]);

const TIMEOUT_MS = 180_000;

/** 未捕获异常的签名。命中即判定为「崩溃」。 */
const CRASH = [
  /SyntaxError/, /ReferenceError/, /TypeError/, /RangeError/,
  /Cannot find module/, /ERR_MODULE_NOT_FOUND/, /ERR_UNKNOWN_BUILTIN_MODULE/,
  /\n\s+at\s+\S+/, /Command failed/, /npm error code/,
];

function joinContinuations(lines) {
  const out = [];
  let buf = '';
  for (const raw of lines) {
    const t = raw.trim();
    if (!t) continue;
    if (t.endsWith('\\')) { buf += t.slice(0, -1).trim() + ' '; continue; }
    buf += t;
    out.push(buf.trim());
    buf = '';
  }
  if (buf.trim()) out.push(buf.trim());
  return out;
}

function stripComment(s) {
  const i = s.search(/\s#/);
  return i >= 0 ? s.slice(0, i).trim() : s.trim();
}

const PLACEHOLDER = /(\.\.\.|<[^>]*>|\$\{[^}]*\})/;

/** 命令里引用的文件参数（用于判断输入是否在仓库里）。 */
function fileArgsOf(cmd) {
  const args = cmd.split(/\s+/);
  const files = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a.startsWith('--')) {
      const next = args[i + 1];
      if (next && /\.(json|jsonl|md|txt|yaml|yml|mjs|js)$/.test(next)) files.push(next);
      continue;
    }
    if (/\.(json|jsonl|md|txt|yaml|yml|mjs|js)$/.test(a)) files.push(a);
  }
  return files;
}

function extractCommands(readme) {
  const out = [];
  const seen = new Set();
  for (const b of [...readme.matchAll(/```[^\n]*\n([\s\S]*?)```/g)]) {
    for (const cmd of joinContinuations(b[1].split('\n'))) {
      const t = stripComment(cmd);
      if (!t || !/^(npm run|npm test|npx |node )/.test(t)) continue;
      if (PLACEHOLDER.test(t)) continue;
      if (seen.has(t)) continue;
      seen.add(t);
      out.push(t);
    }
  }
  return out;
}

function actionOf(cmd) {
  const npmRun = cmd.match(/^npm run ([a-zA-Z0-9:_-]+)/);
  if (npmRun) return npmRun[1];
  const nodeRun = cmd.match(/^node (\S+)\s*([a-zA-Z0-9:_-]+)?/);
  if (nodeRun) return nodeRun[2] || nodeRun[1];
  return '';
}

/** 取命令的**入口脚本**（node 后面的第一个文件），不是数据输入。 */
function entryScriptOf(cmd) {
  const m = cmd.match(/^node (\S+)/);
  if (!m) return null;
  const file = m[1];
  if (file.startsWith('--')) return null;
  return file;
}

/**
 * 命令引用的**数据输入**文件是否都在目录里存在。
 *
 * 刻意**排除入口脚本**：入口脚本不存在说明 README 指向了一个不存在的文件，
 * 这是**文档错误**（应按崩溃处理），不是「示例需自备输入」。
 * 曾经把 `node examples/typo.mjs` 误判成「需自备输入」而放过，
 * 让体检脚本给出了假绿灯。
 */
function missingInputs(dir, cmd) {
  const entry = entryScriptOf(cmd);
  const missing = [];
  for (const f of fileArgsOf(cmd)) {
    if (f === entry) continue; // 入口脚本单独判定
    if (f.startsWith('$') || f.startsWith('~') || f.startsWith('/')) continue;
    if (!existsSync(join(dir, f))) missing.push(f);
  }
  return missing;
}

function classify(r) {
  const out = (r.stdout || '') + (r.stderr || '');
  if (CRASH.some((re) => re.test(out))) {
    const line = (out.split('\n').find((l) => /Error|Cannot find|npm error/.test(l)) || '').trim().slice(0, 180);
    return { kind: 'crash', why: line || `退出码 ${r.status}` };
  }
  if (r.status === 0) return { kind: 'ok' };
  // 非零但没有异常签名 = 工具按设计返回的结论码（1 退化 / 2 用法错 / 3 证据不可信）
  return { kind: 'designed', why: `退出码 ${r.status}（工具按设计返回的结论码）` };
}

function runIn(dir, cmd) {
  const opts = { cwd: dir, encoding: 'utf8', timeout: TIMEOUT_MS, env: { ...process.env, CI: '1' } };
  if (cmd.startsWith('npm ')) {
    const argv = cmd.slice(4).trim().split(/\s+/);
    const r = spawnSync('npm', argv, opts);
    if (r.error && r.error.code === 'ETIMEDOUT') return { kind: 'skip', why: '超时，疑似长驻' };
    return classify(r);
  }
  const m = cmd.match(/^node (\S+)\s*(.*)$/);
  if (!m) return { kind: 'skip', why: '无法解析' };
  const file = m[1];
  const rest = m[2] ? m[2].split(/\s+/) : [];
  if (!file.startsWith('--') && !existsSync(join(dir, file))) {
    // 入口脚本不存在 = README 指向了不存在的文件 → 文档错误，按崩溃处理
    return { kind: 'crash', why: `README 指向的入口脚本不存在：${file}` };
  }
  const r = spawnSync('node', [file, ...rest], opts);
  if (r.error && r.error.code === 'ETIMEDOUT') return { kind: 'skip', why: '超时，疑似长驻' };
  return classify(r);
}

/** 找出要体检的项目目录。 */
function discoverProjects() {
  const args = process.argv.slice(2).filter((a) => !a.startsWith('--'));
  if (args.length) return args.map((a) => resolve(a));
  const parent = resolve(HERE, '..');
  if (existsSync(join(parent, 'package.json')) && existsSync(join(parent, 'README.md'))) {
    return [parent];
  }
  return readdirSync(parent, { withFileTypes: true })
    .filter((d) => d.isDirectory() && d.name !== 'node_modules' && d.name !== '.git' && d.name !== 'scripts')
    .map((d) => join(parent, d.name))
    .filter((d) => existsSync(join(d, 'package.json')) && existsSync(join(d, 'README.md')));
}

const problems = [];
const counts = { ok: 0, designed: 0, missing: 0, skip: 0 };
const targets = discoverProjects();

for (const src of targets) {
  const proj = src.split('/').pop();
  const readmePath = join(src, 'README.md');
  if (!existsSync(readmePath)) continue;
  const readme = readFileSync(readmePath, 'utf8');
  const cmds = extractCommands(readme);

  // 隔离：复制到临时目录跑，避免污染工作区
  const tmp = mkdtempSync(join(tmpdir(), `readme-check-${proj}-`));
  cpSync(src, tmp, { recursive: true, filter: (s) => !s.endsWith('/.git') });

  const bad = [];
  for (const c of cmds) {
    const action = actionOf(c);
    if (SKIP_WORDS.has(action) || action === '--version') { counts.skip++; continue; }
    const missing = missingInputs(tmp, c);
    if (missing.length) {
      // 输入文件不在仓库里 —— 归类为「示例需自备输入」，不算失败
      counts.missing++;
      continue;
    }
    const res = runIn(tmp, c);
    if (res.kind === 'crash') { bad.push({ cmd: c, why: res.why }); continue; }
    counts[res.kind] = (counts[res.kind] || 0) + 1;
  }
  rmSync(tmp, { recursive: true, force: true });

  if (bad.length) {
    problems.push({ proj, bad });
    console.log(`✗ ${proj}`);
    for (const b of bad) console.log(`    ${b.cmd}\n      → ${b.why}`);
  } else {
    console.log(`✓ ${proj}  （${cmds.length} 条 README 命令，无崩溃）`);
  }
}

console.log(
  `\n合计：正常退出 ${counts.ok} · 按设计返回结论码 ${counts.designed} · ` +
  `需自备输入 ${counts.missing} · 跳过 ${counts.skip} · 崩溃 ${problems.length}`,
);
if (problems.length) {
  console.log('\n崩溃清单：');
  for (const p of problems) for (const b of p.bad) console.log(`  ${p.proj}  ${b.cmd}  ${b.why}`);
  process.exitCode = 1;
}
