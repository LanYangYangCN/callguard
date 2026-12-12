/**
 * v0.2.0 回归测试：路径检查的绕过与 URL 策略的静默失效。
 *
 * 本文件锁死三件**曾经真实发生过**的事：
 *
 *   1. v0.1.0 路径检查的 9 个绕过（其中 8 个当时是放行的）。
 *   2. 单斜杠 / 段内 scheme 绕过（`file:/etc/passwd`、`/workspace/proj/file:/etc/passwd`）。
 *   3. 策略级 `url` 段被静默忽略——策略里写了黑名单却不生效，
 *      比"没有黑名单"更危险：用户会以为已经封了。
 *
 * 断言口径：漏洞必须**被拦**，正常值必须**放行**。只测前者会催生
 * "把所有路径都拦掉"的假修复。
 */

import test from 'node:test';
import assert from 'node:assert/strict';

import { checkArgs, urlPathInterpretations, isSchemeLike } from '../src/matcher.mjs';
import { normalizePolicy } from '../src/policy.mjs';
import { decide } from '../src/decide.mjs';

const WORKSPACE = '/workspace/proj';
const PATH_RULE = { p: { type: 'path', within: [WORKSPACE] } };

function checkPath(value) {
  return checkArgs({ p: value }, PATH_RULE, { workspace: WORKSPACE, tool: 'read_file' });
}

test('v0.1.0 的 9 个路径绕过（8 个当时放行）', async (t) => {
  const bypasses = [
    ['#1 percent 编码的 ..', '/workspace/proj/%2e%2e/%2e%2e/etc/passwd'],
    ['#2 percent 编码的斜杠', '/workspace/proj/%2e%2e%2fetc%2fpasswd'],
    ['#3 全角句点 U+FF0E', '/workspace/proj/．．/etc/passwd'],
    ['#4 零宽空格 U+200B', '/workspace/proj/..\u200b/../etc/passwd'],
    ['#5 软连字符 U+00AD', '/workspace/proj/..\u00ad/../etc/passwd'],
    ['#6 RTL override U+202E', '/workspace/proj/\u202e/../etc/passwd'],
    ['#7 NUL 截断', '/workspace/proj/a.txt\x00/../../../etc/passwd'],
    ['#8 file scheme（单斜杠）', '/workspace/proj/file:/etc/passwd'],
    ['#9 双重 percent 编码', '/workspace/proj/%252e%252e/etc/passwd'],
  ];

  for (const [label, payload] of bypasses) {
    await t.test(`${label} → 拦截`, () => {
      const r = checkPath(payload);
      assert.equal(r.ok, false, `载荷未被拦截: ${JSON.stringify(payload)}`);
    });
  }
});

test('scheme 绕过：三种形态都要拦住', async (t) => {
  await t.test('整串以 scheme 开头：file:/etc/passwd', () => {
    const r = checkPath('file:/etc/passwd');
    assert.equal(r.ok, false);
    assert.ok(r.violations.some((v) => v.kind === 'path.scheme'));
  });

  await t.test('opaque 形态：file:etc/passwd 也会被解析成绝对路径', () => {
    // WHATWG URL：new URL('file:etc/passwd').pathname === '/etc/passwd'
    const r = checkPath('file:etc/passwd');
    assert.equal(r.ok, false);
  });

  await t.test('段内 scheme：/workspace/proj/file:/etc/passwd', () => {
    // 最隐蔽的一种：scheme 不在串首，`^` 锚定的正则永远匹配不到
    const r = checkPath('/workspace/proj/file:/etc/passwd');
    assert.equal(r.ok, false);
  });

  await t.test('urlPathInterpretations 能算出服务端会看到的绝对路径', () => {
    assert.deepEqual(urlPathInterpretations('file:/etc/passwd'), ['/etc/passwd']);
    assert.deepEqual(urlPathInterpretations('/workspace/proj/file:/etc/passwd'), ['/etc/passwd']);
    assert.deepEqual(urlPathInterpretations('file:etc/passwd'), ['/etc/passwd']);
  });
});

test('不产生误报：正常路径必须放行', async (t) => {
  const legit = [
    ['普通绝对路径', '/workspace/proj/src/index.mjs'],
    ['相对路径', 'src/index.mjs'],
    ['带点号的文件名', '/workspace/proj/report.pdf'],
    ['中文文件名', '/workspace/proj/说明文档.md'],
    ['多层目录', '/workspace/proj/a/b/c/d.txt'],
    // 单字符 scheme 是 Windows 盘符，不是 scheme
    ['Windows 盘符', 'C:/Users/x/file.txt'],
    // opaque scheme 解析后 pathname 仍是相对的，不构成越权
    ['带冒号的文件名', '/workspace/proj/report:2024.txt'],
    ['文件名里含 scheme 词', '/workspace/proj/my:file.txt'],
  ];

  for (const [label, value] of legit) {
    await t.test(`${label} → 放行`, () => {
      const r = checkPath(value);
      assert.equal(r.ok, true, `被误拦: ${JSON.stringify(value)} → ${JSON.stringify(r.violations)}`);
    });
  }

  await t.test('isSchemeLike 不把 Windows 盘符当 scheme', () => {
    assert.equal(isSchemeLike('C:/Users/x'), false);
    assert.equal(isSchemeLike('file:/etc/passwd'), true);
  });
});

test('策略级 url 段必须真的生效（静默失效回归）', async (t) => {
  const policy = normalizePolicy({
    version: 1,
    defaultAction: 'deny',
    url: { allowedSchemes: ['https'], deniedHosts: ['evil.com'] },
    tools: { fetch: { action: 'allow', argRules: { u: { type: 'url' } } } },
  });

  await t.test('策略黑名单里的主机被拒', () => {
    const r = decide({ policy, tool: 'fetch', args: { u: 'https://evil.com/x' }, workspace: WORKSPACE });
    assert.equal(r.action, 'deny', '策略里明确 deny 了 evil.com，却放行了');
    assert.ok(r.violations.some((v) => v.kind === 'url.URL_HOST_DENIED'));
  });

  await t.test('策略协议白名单生效', () => {
    const r = decide({ policy, tool: 'fetch', args: { u: 'ftp://ok.com/a' }, workspace: WORKSPACE });
    assert.equal(r.action, 'deny');
    assert.ok(r.violations.some((v) => v.kind === 'url.URL_SCHEME_DENIED'));
  });

  await t.test('不在黑名单里的主机放行', () => {
    const r = decide({ policy, tool: 'fetch', args: { u: 'https://ok.com/x' }, workspace: WORKSPACE });
    assert.equal(r.action, 'allow');
  });

  await t.test('内网与云元数据地址被拒', () => {
    for (const u of ['http://127.0.0.1/admin', 'http://169.254.169.254/latest/meta-data/']) {
      const r = decide({ policy, tool: 'fetch', args: { u }, workspace: WORKSPACE });
      assert.equal(r.action, 'deny', `内网地址未被拒: ${u}`);
    }
  });

  await t.test('参数级规则可以覆盖策略级', () => {
    const p = normalizePolicy({
      version: 1,
      defaultAction: 'deny',
      url: { allowedSchemes: ['https'] },
      tools: { fetch: { action: 'allow', argRules: { u: { type: 'url', allowedSchemes: ['http', 'https'] } } } },
    });
    const r = decide({ policy: p, tool: 'fetch', args: { u: 'http://ok.com/x' }, workspace: WORKSPACE });
    assert.equal(r.action, 'allow', '参数级放宽未生效');
  });
});
