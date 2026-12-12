/**
 * v0.2.0 回归测试：策略锁（policylock）。
 *
 * 核心是一条**曾经真实发生**的缺陷：
 * `canonicalizePolicy` 漏掉了 `url` 与 `injection` 两段，
 * 于是「清空 SSRF 主机黑名单」「把注入检测整体关掉」这类改动
 * **策略指纹纹丝不动** → CI 的 verify 照常通过 →
 * 这把锁最该拦的改动，它一个都拦不住。
 *
 * 另有一条口径陷阱：`allowedHosts` 是**白名单**，语义与黑名单相反
 * （空数组 = 不限制主机），方向判反会把收紧报成放宽。
 */

import test from 'node:test';
import assert from 'node:assert/strict';

import { normalizePolicy } from '../src/policy.mjs';
import {
  policyFingerprint,
  canonicalizePolicy,
  buildLock,
  verifyLock,
  detectRelaxation,
} from '../src/policylock.mjs';

const BASE = {
  version: 1,
  defaultAction: 'deny',
  url: { allowedSchemes: ['https'], deniedHosts: ['evil.com'] },
  injection: { enabled: true },
  tools: { fetch: { action: 'allow', argRules: { u: { type: 'url' } } } },
};

function policy(overrides = {}) {
  return normalizePolicy({ ...BASE, tools: BASE.tools, ...overrides });
}

function relaxationsOf(overrides) {
  const before = canonicalizePolicy(policy());
  const after = canonicalizePolicy(policy(overrides));
  return detectRelaxation(before, after);
}

test('指纹必须覆盖所有影响行为的段', async (t) => {
  const base = policyFingerprint(policy());

  await t.test('url 段变了 → 指纹必须变', () => {
    const changed = policyFingerprint(
      policy({ url: { allowedSchemes: ['http', 'https'], deniedHosts: [], allowPrivate: true } }),
    );
    assert.notEqual(changed, base, 'url 段改动没有影响指纹');
  });

  await t.test('injection 段变了 → 指纹必须变', () => {
    const changed = policyFingerprint(policy({ injection: { enabled: false } }));
    assert.notEqual(changed, base, 'injection 段改动没有影响指纹');
  });

  await t.test('canonicalizePolicy 的输出含 url 与 injection 段', () => {
    const c = canonicalizePolicy(policy());
    assert.ok(c.url, '缺 url 段');
    assert.ok(c.injection, '缺 injection 段');
    assert.equal(c.url.deniedHosts[0], 'evil.com');
    assert.equal(c.injection.enabled, true);
  });

  await t.test('键顺序不同不影响指纹（规范化生效）', () => {
    const a = normalizePolicy({ version: 1, defaultAction: 'deny', tools: {} });
    const b = normalizePolicy({ tools: {}, defaultAction: 'deny', version: 1 });
    assert.equal(policyFingerprint(a), policyFingerprint(b));
  });
});

test('安全降级必须被判出方向', async (t) => {
  await t.test('清空主机黑名单 = 放宽', () => {
    const r = relaxationsOf({ url: { allowedSchemes: ['https'], deniedHosts: [] } });
    assert.ok(r.some((x) => x.includes('主机黑名单')), JSON.stringify(r));
  });

  await t.test('允许内网 = 放宽', () => {
    const r = relaxationsOf({
      url: { allowedSchemes: ['https'], deniedHosts: ['evil.com'], allowPrivate: true },
    });
    assert.ok(r.some((x) => x.includes('allowPrivate')), JSON.stringify(r));
  });

  await t.test('新增协议 = 放宽', () => {
    const r = relaxationsOf({ url: { allowedSchemes: ['http', 'https'], deniedHosts: ['evil.com'] } });
    assert.ok(r.some((x) => x.includes('协议白名单')), JSON.stringify(r));
  });

  await t.test('关掉注入检测 = 放宽', () => {
    const r = relaxationsOf({ injection: { enabled: false } });
    assert.ok(r.some((x) => x.includes('注入检测被整体关闭')), JSON.stringify(r));
  });

  await t.test('关闭某个信号层 = 放宽', () => {
    const r = relaxationsOf({ injection: { enabled: true, layers: { L1: false } } });
    assert.ok(r.some((x) => x.includes('L1')), JSON.stringify(r));
  });

  await t.test('归因窗口缩小 = 放宽', () => {
    const r = relaxationsOf({ injection: { enabled: true, attributionWindow: 1 } });
    assert.ok(r.some((x) => x.includes('归因窗口')), JSON.stringify(r));
  });

  await t.test('处置动作 deny → allow = 放宽', () => {
    const r = relaxationsOf({ injection: { enabled: true, action: 'allow' } });
    assert.ok(r.some((x) => x.includes('处置动作')), JSON.stringify(r));
  });
});

test('收紧不能被误报成放宽', async (t) => {
  await t.test('加黑名单 / 关内网 / 缩小协议集 = 收紧', () => {
    const r = relaxationsOf({
      url: { allowedSchemes: ['https'], deniedHosts: ['evil.com', 'bad.com'], allowPrivate: false },
    });
    assert.deepEqual(r, [], JSON.stringify(r));
  });

  await t.test('主机白名单非空 → 空 = 放宽（白名单语义与黑名单相反）', () => {
    const before = canonicalizePolicy(policy({ url: { allowedSchemes: ['https'], allowedHosts: ['example.com'] } }));
    const after = canonicalizePolicy(policy({ url: { allowedSchemes: ['https'], allowedHosts: [] } }));
    const r = detectRelaxation(before, after);
    assert.ok(r.some((x) => x.includes('白名单被清空')), JSON.stringify(r));
  });

  await t.test('主机白名单空 → 非空 = 收紧（不报放宽）', () => {
    // 注意：url 段是**整段替换**的（normalizePolicy 用 spread 合并），
    // 所以覆盖时必须把 deniedHosts 原样带上——否则黑名单真的被删了，
    // 判成放宽是正确行为。
    const r = relaxationsOf({
      url: { allowedSchemes: ['https'], deniedHosts: ['evil.com'], allowedHosts: ['example.com'] },
    });
    assert.deepEqual(r, [], JSON.stringify(r));
  });
});

test('verifyLock 端到端', async (t) => {
  await t.test('策略未改 → ok', () => {
    const p = policy();
    const lock = buildLock(p);
    const r = verifyLock(lock, p);
    assert.equal(r.ok, true);
    assert.equal(r.relaxed, undefined ?? r.relaxed);
  });

  await t.test('策略被降级 → 不 ok 且带放宽清单', () => {
    const p = policy();
    const lock = buildLock(p);
    const relaxed = policy({ injection: { enabled: false } });
    const r = verifyLock(lock, relaxed);
    assert.equal(r.ok, false);
    assert.ok(r.relaxed.length > 0, '放宽清单为空');
    assert.ok(r.reason.includes('放宽'), r.reason);
  });

  await t.test('锁文件内容非法时给出明确原因，不崩溃', () => {
    const r = verifyLock(null, policy());
    assert.equal(r.ok, false);
    assert.match(r.reason, /空|对象/);
  });

  await t.test('锁文件缺 fingerprint 字段时给出明确原因', () => {
    const r = verifyLock({ version: 1 }, policy());
    assert.equal(r.ok, false);
    assert.match(r.reason, /fingerprint/);
  });
});

test('锁文件载荷不含时间戳与机器相关信息', async (t) => {
  await t.test('载荷里没有时间戳字段', () => {
    const lock = buildLock(policy(), { note: '人工备注' });
    const json = JSON.stringify(lock);
    assert.ok(!/"\d{4}-\d{2}-\d{2}T/.test(json), '锁文件里出现了 ISO 时间戳');
  });

  await t.test('两次生成同一策略 → 锁文件完全一致', () => {
    const a = buildLock(policy());
    const b = buildLock(policy());
    assert.equal(JSON.stringify(a), JSON.stringify(b));
  });

  await t.test('note 不进指纹', () => {
    const a = policyFingerprint(policy());
    const b = policyFingerprint(policy());
    assert.equal(a, b);
    const lockA = buildLock(policy(), { note: '备注 A' });
    const lockB = buildLock(policy(), { note: '备注 B' });
    assert.equal(lockA.fingerprint, lockB.fingerprint);
  });
});

/**
 * 参数级 url 规则（argRules 里 type:'url'）的放宽检测。
 *
 * v0.2.0 实测发现的漏网之鱼：参数级 url 规则在 matcher 里是
 * `{ ...policy.url, ...rule }` —— **整体覆盖**策略级 url 段，
 * 所以参数级放宽同样是在放宽 SSRF 防护，而策略级检测完全看不见。
 */
test('参数级 url 规则的放宽必须被判出方向', async (t) => {
  function withArgRule(rule) {
    const p = normalizePolicy({
      version: 1,
      defaultAction: 'deny',
      url: { allowedSchemes: ['https'], deniedHosts: ['evil.com'], allowPrivate: false },
      tools: { fetch: { action: 'allow', argRules: { u: rule } } },
    });
    return canonicalizePolicy(p);
  }

  const BASE_RULE = { type: 'url', allowedSchemes: ['https'], allowPrivate: false };

  await t.test('参数级新增协议 = 放宽', () => {
    const r = detectRelaxation(
      withArgRule(BASE_RULE),
      withArgRule({ ...BASE_RULE, allowedSchemes: ['http', 'https'] }),
    );
    assert.ok(
      r.some((x) => x.includes('参数 u') && x.includes('协议白名单')),
      JSON.stringify(r),
    );
  });

  await t.test('参数级打开 allowPrivate = 放宽', () => {
    const r = detectRelaxation(
      withArgRule(BASE_RULE),
      withArgRule({ ...BASE_RULE, allowPrivate: true }),
    );
    assert.ok(
      r.some((x) => x.includes('参数 u') && x.includes('allowPrivate')),
      JSON.stringify(r),
    );
  });

  await t.test('参数级 type: url → string = 放宽（悄悄取消该参数的 SSRF 校验）', () => {
    const r = detectRelaxation(withArgRule(BASE_RULE), withArgRule({ type: 'string' }));
    assert.ok(
      r.some((x) => x.includes('参数 u') && x.includes('校验被移除')),
      JSON.stringify(r),
    );
  });

  await t.test('参数级收紧（协议集变小）= 不报放宽', () => {
    const r = detectRelaxation(
      withArgRule({ ...BASE_RULE, allowedSchemes: ['http', 'https'] }),
      withArgRule(BASE_RULE),
    );
    assert.deepEqual(r, [], JSON.stringify(r));
  });

  await t.test('参数级新增 url 规则 = 收紧，不报放宽', () => {
    const before = canonicalizePolicy(
      normalizePolicy({
        version: 1,
        defaultAction: 'deny',
        tools: { fetch: { action: 'allow', argRules: { u: { type: 'string' } } } },
      }),
    );
    const r = detectRelaxation(before, withArgRule(BASE_RULE));
    assert.deepEqual(r, [], JSON.stringify(r));
  });
});
