import assert from 'node:assert/strict';
import { test, describe } from 'node:test';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { loadPolicy, normalizePolicy } from '../src/policy.mjs';
import { PolicyError } from '../src/matcher.mjs';

describe('策略加载', () => {
  test('默认动作非法时抛错', () => {
    assert.throws(() => normalizePolicy({ version: 1, defaultAction: 'maybe' }), PolicyError);
  });

  test('工具级 action 非法时抛错', () => {
    assert.throws(() => normalizePolicy({ version: 1, tools: { a: { action: 'nope' } } }), PolicyError);
  });

  test('归一化补齐默认值', () => {
    const p = normalizePolicy({ version: 1 });
    assert.equal(p.defaultAction, 'deny');
    assert.equal(p.redact.mode, 'both');
    assert.deepEqual(p.tools, {});
  });

  test('从文件加载', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-policy-'));
    const file = path.join(dir, 'p.json');
    fs.writeFileSync(file, JSON.stringify({ version: 1, defaultAction: 'allow' }));
    const p = loadPolicy(file);
    assert.equal(p.defaultAction, 'allow');
    fs.rmSync(dir, { recursive: true, force: true });
  });

  test('非法 JSON 抛 PolicyError', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-policy-'));
    const file = path.join(dir, 'p.json');
    fs.writeFileSync(file, '{ not json');
    assert.throws(() => loadPolicy(file), PolicyError);
    fs.rmSync(dir, { recursive: true, force: true });
  });

  test('示例策略可被加载', () => {
    const p = loadPolicy(new URL('../fixtures/policy.demo.json', import.meta.url).pathname);
    assert.equal(p.tools.read_file.action, 'allow');
    assert.equal(p.tools.danger_tool.hide, true);
    assert.equal(p.budget.maxCalls, 50);
  });
});
