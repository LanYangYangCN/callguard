import assert from 'node:assert/strict';
import { test, describe } from 'node:test';
import { checkArg, checkArgs, isInside, resolvePath, PolicyError } from '../src/matcher.mjs';

const ctx = { workspace: '/tmp/ws' };

describe('path 规则', () => {
  test('工作区内的绝对路径通过', () => {
    const r = checkArg('/tmp/ws/src/a.js', { type: 'path', within: ['${workspace}'] }, ctx);
    assert.equal(r.ok, true);
  });

  test('工作区外的绝对路径被拒', () => {
    const r = checkArg('/etc/passwd', { type: 'path', within: ['${workspace}'] }, ctx);
    assert.equal(r.ok, false);
    assert.equal(r.violations[0].kind, 'path.within');
  });

  test('相对路径按工作区解析，路径穿越被拒', () => {
    const r = checkArg('../../etc/passwd', { type: 'path', within: ['${workspace}'] }, ctx);
    assert.equal(r.ok, false);
  });

  test('工作区内的相对路径通过', () => {
    const r = checkArg('src/a.js', { type: 'path', within: ['${workspace}'] }, ctx);
    assert.equal(r.ok, true);
  });

  test('outside 规则命中即拒', () => {
    const r = checkArg('/tmp/ws/.env', { type: 'path', outside: ['${workspace}/.env'] }, ctx);
    assert.equal(r.ok, false);
    assert.equal(r.violations[0].kind, 'path.outside');
  });

  test('isInside 边界正确', () => {
    assert.equal(isInside('/a/b', '/a/b/c'), true);
    assert.equal(isInside('/a/b', '/a/b'), true);
    assert.equal(isInside('/a/b', '/a/bc'), false);
  });

  test('resolvePath 展开 ~ 与 ${workspace}', () => {
    assert.equal(resolvePath('${workspace}/x', ctx), '/tmp/ws/x');
  });
});

describe('string 规则', () => {
  test('notMatches 命中即拒', () => {
    const r = checkArg('rm -rf /', { type: 'string', notMatches: ['(?i)rm\\s+-rf\\s+/'] }, ctx);
    assert.equal(r.ok, false);
    assert.equal(r.violations[0].kind, 'notMatches');
  });

  test('notMatches 未命中则通过', () => {
    const r = checkArg('ls -la', { type: 'string', notMatches: ['(?i)rm\\s+-rf\\s+/'] }, ctx);
    assert.equal(r.ok, true);
  });

  test('contains / maxLength', () => {
    assert.equal(checkArg('hello world', { type: 'string', contains: ['world'] }, ctx).ok, true);
    assert.equal(checkArg('hello', { type: 'string', contains: ['world'] }, ctx).ok, false);
    assert.equal(checkArg('abcdef', { type: 'string', maxLength: 3 }, ctx).ok, false);
  });

  test('null 值默认拒绝，nullable 允许', () => {
    assert.equal(checkArg(null, { type: 'string' }, ctx).ok, false);
    assert.equal(checkArg(null, { type: 'string', nullable: true }, ctx).ok, true);
  });
});

describe('enum / number 规则', () => {
  test('enum 白名单', () => {
    assert.equal(checkArg('read', { type: 'enum', values: ['read', 'write'] }, ctx).ok, true);
    assert.equal(checkArg('exec', { type: 'enum', values: ['read', 'write'] }, ctx).ok, false);
  });

  test('number 上下界', () => {
    assert.equal(checkArg(5, { type: 'number', min: 1, max: 10 }, ctx).ok, true);
    assert.equal(checkArg(50, { type: 'number', min: 1, max: 10 }, ctx).ok, false);
  });
});

describe('checkArgs', () => {
  test('缺少必填参数会被记录', () => {
    const r = checkArgs({}, { path: { type: 'path', required: true } }, ctx);
    assert.equal(r.ok, false);
    assert.equal(r.violations[0].kind, 'required');
  });

  test('违规信息带上参数名', () => {
    const r = checkArgs({ path: '/etc/passwd' }, { path: { type: 'path', within: ['${workspace}'] } }, ctx);
    assert.equal(r.ok, false);
    assert.equal(r.violations[0].arg, 'path');
  });
});

test('非法正则抛出 PolicyError', () => {
  assert.throws(() => checkArg('x', { type: 'string', matches: ['(['] }, ctx), PolicyError);
});
