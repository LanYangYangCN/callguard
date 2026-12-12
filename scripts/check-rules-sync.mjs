#!/usr/bin/env node
/**
 * 文档 ↔ 实现 对账脚本。
 *
 * README 里写的数字与规则表，**必须和代码实际行为一致**。
 * 文档漂移比没有文档更危险：读者会照着错的数字做判断。
 *
 * 四条设计铁律（都踩过坑）：
 *
 * 1. **用例数要实跑**。用 `spawnSync(node, ['--test'])` 解析 TAP 的 `# tests N`，
 *    不能静态数 `test(` 的个数——嵌套结构、辅助函数里生成的用例会漏数。
 * 2. **历史数字要剥离**。README 的「优化前后对比」表同时写着新旧两个数，
 *    不剥离的话，把代码回退到旧值反而能骗过检查。
 *    剥离方式：README 里用 `<!-- sync-ignore:start -->` /
 *    `<!-- sync-ignore:end -->` 显式圈出「这些数字是历史值，不参与对账」。
 * 3. **语义是严格相等**，不是「包含」。README 里写 273 就是 273，
 *    写成 1273 也必须报错。
 * 4. **对账覆盖面要逐项目独立检查**。不要假设「上一个项目做了这个项目就做了」——
 *    ctxretain 的对账脚本漏掉「导出数」，结果 README 写 89 实际 92 长期没人发现。
 *
 * 退出码：0 全部通过 / 1 有对账失败 / 2 用法错误
 */

import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const README = path.join(ROOT, 'README.md');

/** 对账项：name / check */
const checks = [];
let failures = 0;

function record(name, ok, detail) {
  checks.push({ name, ok, detail });
  if (!ok) failures += 1;
  const mark = ok ? '✅' : '❌';
  process.stdout.write(`${mark} ${name}${detail ? ` — ${detail}` : ''}\n`);
}

function readReadme() {
  const raw = fs.readFileSync(README, 'utf8');
  // 剥离 sync-ignore 区块：里面是历史值（优化前后对比表），不参与对账
  const stripped = raw.replace(
    /<!--\s*sync-ignore:start\s*-->[\s\S]*?<!--\s*sync-ignore:end\s*-->/g,
    '',
  );
  return { raw, text: stripped };
}

// ---------------------------------------------------------------------------
// 1. 用例数：实跑 node --test，解析 TAP 的 "# tests N"
// ---------------------------------------------------------------------------
function countTests() {
  const r = spawnSync(process.execPath, ['--test'], {
    cwd: ROOT,
    encoding: 'utf8',
    timeout: 120000,
  });
  const out = `${r.stdout ?? ''}${r.stderr ?? ''}`;
  const m = out.match(/^# tests (\d+)$/m);
  if (!m) return { count: null, raw: out.slice(-2000) };
  return { count: Number(m[1]), raw: '' };
}

// ---------------------------------------------------------------------------
// 2. 导出数：实跑 import index.mjs 数 Object.keys
// ---------------------------------------------------------------------------
async function countExports() {
  const mod = await import(path.join(ROOT, 'src/index.mjs'));
  return Object.keys(mod).length;
}

// ---------------------------------------------------------------------------
// 3. CLI 子命令：从 cli.mjs 的 switch 里解析
// ---------------------------------------------------------------------------
function cliCommands() {
  const src = fs.readFileSync(path.join(ROOT, 'src/cli.mjs'), 'utf8');
  const found = new Set();
  const re = /case\s+'([a-z][a-z-]*)'\s*:/g;
  let m;
  while ((m = re.exec(src)) !== null) found.add(m[1]);
  found.delete('help');
  found.delete('--help');
  found.delete('-h');
  return found;
}

// ---------------------------------------------------------------------------
// 4. 参数规则类型：从 matcher.mjs 的 switch 里解析
// ---------------------------------------------------------------------------
function argRuleTypes() {
  const src = fs.readFileSync(path.join(ROOT, 'src/matcher.mjs'), 'utf8');
  const start = src.indexOf('export function checkArg(');
  if (start === -1) return new Set();
  const body = src.slice(start, src.indexOf('\n}', start));
  const found = new Set();
  const re = /case\s+'([a-z]+)'\s*:/g;
  let m;
  while ((m = re.exec(body)) !== null) found.add(m[1]);
  return found;
}

// ---------------------------------------------------------------------------
// 5. README 里的表格里出现的命令（§3 命令表第一列的反引号内容）
// ---------------------------------------------------------------------------
function readmeCommands(text) {
  const found = new Set();
  const section = text.slice(text.indexOf('## 3. 命令'), text.indexOf('## 4. '));
  const re = /^\|\s*`([a-z][a-z-]*)\s/gm;
  let m;
  while ((m = re.exec(section)) !== null) found.add(m[1]);
  return found;
}

/** README §4.2 参数规则类型表里的 type 值。 */
function readmeArgTypes(text) {
  const found = new Set();
  const start = text.indexOf('### 4.2');
  if (start === -1) return found;
  const section = text.slice(start, text.indexOf('### 4.3', start));
  const re = /^\|\s*`([a-z]+)`\s*\|/gm;
  let m;
  while ((m = re.exec(section)) !== null) found.add(m[1]);
  return found;
}

/** README §7 依赖表里的「运行时依赖」与「开发依赖」数字。 */
function readmeDependencyCounts(text) {
  const out = {};
  const re = /^\|\s*(运行时依赖|开发依赖)\s*\|\s*(\d+)\s*\|/gm;
  let m;
  while ((m = re.exec(text)) !== null) out[m[1]] = Number(m[2]);
  return out;
}

/** README §8 里「全量测试（N 个用例）」的数字。 */
function readmeTestCount(text) {
  const m = text.match(/全量测试[（(]\s*(\d+)\s*个用例\s*[）)]/);
  return m ? Number(m[1]) : null;
}

/** README 里声明的公开导出数：「公开导出 **N** 个」这类写法。 */
function readmeExportCount(text) {
  const m = text.match(/公开导出[^\n]*?\*\*(\d+)\*\*/);
  return m ? Number(m[1]) : null;
}

/** README 的 SARIF 规则表里出现的规则码。 */
function readmeSarifRuleIds(text) {
  const found = new Set();
  const re = /^\|\s*`(CG-[A-Z-]+)`\s*\|/gm;
  let m;
  while ((m = re.exec(text)) !== null) found.add(m[1]);
  return found;
}

/** 代码里实际注册的 SARIF 规则码（从 src/cli.mjs 的 SARIF_RULES 数组解析）。 */
function codeSarifRuleIds() {
  const src = fs.readFileSync(path.join(ROOT, 'src/cli.mjs'), 'utf8');
  const found = new Set();
  const re = /id:\s*'(CG-[A-Z-]+)'/g;
  let m;
  while ((m = re.exec(src)) !== null) found.add(m[1]);
  return found;
}

/** README 里声明的退出码集合：「退出码：`0` 通过 / `1` 发现问题 / `2` 用法错误」。 */
function readmeExitCodes(text) {
  const found = new Set();
  for (const m of text.matchAll(/`(\d)`\s*(?:通过|发现问题|用法错误)/g)) found.add(Number(m[1]));
  for (const m of text.matchAll(/(?:^|[^\d])(\d)\s*(?:通过|发现问题|用法错误)(?:\s*\/\s*`?\d`?\s*(?:通过|发现问题|用法错误))*/g)) {
    found.add(Number(m[1]));
  }
  return [...found].sort((a, b) => a - b);
}

// ---------------------------------------------------------------------------
// 主流程
// ---------------------------------------------------------------------------
const { raw, text } = readReadme();

// 1. 用例数
const t = countTests();
if (t.count === null) {
  record('用例数对账', false, `实跑 node --test 失败，无法解析 TAP 输出：${t.raw.slice(-300)}`);
} else {
  const declared = readmeTestCount(text);
  if (declared === null) {
    record('用例数对账', false, `README §8 里找不到「全量测试（N 个用例）」的写法（实跑为 ${t.count}）`);
  } else {
    record(
      '用例数对账',
      declared === t.count,
      `README 写 ${declared}，实跑 ${t.count}`,
    );
  }
}

// 2. 导出数
const exports = await countExports();
const declaredExports = readmeExportCount(text);
if (declaredExports === null) {
  record('导出数对账', false, `README 里找不到「公开导出 **N** 个」的写法（实际 ${exports} 个）`);
} else {
  record('导出数对账', declaredExports === exports, `README 写 ${declaredExports}，实际 ${exports}`);
}

// 3. CLI 子命令
const cli = cliCommands();
const rdCmds = readmeCommands(text);
const missing = [...cli].filter((c) => !rdCmds.has(c)).sort();
const extra = [...rdCmds].filter((c) => !cli.has(c)).sort();
record(
  'CLI 命令表对账',
  missing.length === 0 && extra.length === 0,
  missing.length || extra.length
    ? `README 缺 ${missing.join(', ') || '无'}；README 多写了 ${extra.join(', ') || '无'}`
    : `${cli.size} 个子命令全部一致`,
);

// 4. 参数规则类型
const types = argRuleTypes();
const rdTypes = readmeArgTypes(text);
const missingTypes = [...types].filter((x) => !rdTypes.has(x)).sort();
const extraTypes = [...rdTypes].filter((x) => !types.has(x)).sort();
record(
  '参数规则类型对账',
  missingTypes.length === 0 && extraTypes.length === 0,
  missingTypes.length || extraTypes.length
    ? `README 缺 ${missingTypes.join(', ') || '无'}；README 多写了 ${extraTypes.join(', ') || '无'}`
    : `${types.size} 种类型全部一致`,
);

// 5. 依赖
const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
const deps = readmeDependencyCounts(text);
const runtime = Object.keys(pkg.dependencies ?? {}).length;
const dev = Object.keys(pkg.devDependencies ?? {}).length;
record(
  '依赖清单对账',
  deps['运行时依赖'] === runtime && deps['开发依赖'] === dev,
  `README 写 运行 ${deps['运行时依赖'] ?? '?'} / 开发 ${deps['开发依赖'] ?? '?'}，package.json 是 运行 ${runtime} / 开发 ${dev}`,
);

// 6. 零依赖铁律
record(
  '零运行时依赖铁律',
  runtime === 0 && dev === 0,
  runtime === 0 && dev === 0 ? '依赖表为空' : `发现 ${runtime + dev} 个依赖`,
);

// 7. sync-ignore 区块必须真的存在（否则「剥离历史数字」这条机制形同虚设）
const hasIgnore = raw.includes('sync-ignore:start') && raw.includes('sync-ignore:end');
record(
  '历史数字剥离区块存在',
  hasIgnore,
  hasIgnore ? 'README 用 sync-ignore 圈出了历史值' : 'README 里找不到 sync-ignore 区块',
);

// 8. SARIF 规则表：README 声明的规则码必须和代码里注册的完全一致
//
// 这一项是 Day 10 教训的延续：**对账覆盖面要逐项目独立检查**。
// ctxretain 的对账脚本只管 CR/IT 两张规则表，导出数无人管，
// 结果 README 写 89、实际 92 长期没人发现。
// SARIF 规则表是 v0.2.0 新增的对外契约 —— 规则码错了，
// GitHub Code Scanning 那边就认不出来，等于白导出。
const sarifCode = codeSarifRuleIds();
const sarifReadme = readmeSarifRuleIds(text);
const sarifMissing = [...sarifCode].filter((x) => !sarifReadme.has(x)).sort();
const sarifExtra = [...sarifReadme].filter((x) => !sarifCode.has(x)).sort();
record(
  'SARIF 规则表对账',
  sarifMissing.length === 0 && sarifExtra.length === 0,
  sarifMissing.length || sarifExtra.length
    ? `README 缺 ${sarifMissing.join(', ') || '无'}；README 多写了 ${sarifExtra.join(', ') || '无'}`
    : `${sarifCode.size} 条规则全部一致`,
);

// 9. 退出码集合：README 声明的必须等于代码里的契约 {0,1,2}
//
// 退出码是 CI 的接口 —— 声明 3 个而代码返回 4 个，
// 或者反过来，CI 的红绿判断就是错的。
const EXIT_CODE_CONTRACT = [0, 1, 2];
const rdExit = readmeExitCodes(text);
const exitSame =
  rdExit.length === EXIT_CODE_CONTRACT.length &&
  rdExit.every((v, i) => v === EXIT_CODE_CONTRACT[i]);
record(
  '退出码集合对账',
  exitSame,
  exitSame
    ? `README 与契约一致（${EXIT_CODE_CONTRACT.join(' / ')}）`
    : `README 写 ${rdExit.join(' / ') || '（未找到）'}，契约是 ${EXIT_CODE_CONTRACT.join(' / ')}`,
);

process.stdout.write('\n');
if (failures > 0) {
  process.stdout.write(`对账失败：${failures}/${checks.length} 项不通过\n`);
  process.exitCode = 1;
} else {
  process.stdout.write(`对账通过：${checks.length}/${checks.length} 项一致\n`);
  process.exitCode = 0;
}
