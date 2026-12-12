import assert from 'node:assert/strict';
import { test, describe } from 'node:test';
import { compileRedact, fingerprint, BUILTIN_DETECTORS } from '../src/redact.mjs';

describe('内置检测器', () => {
  test('OpenAI / Anthropic 风格密钥被替换', () => {
    const r = compileRedact({ mode: 'both' });
    const out = r.redactString('key=sk-ant-abcdefghijklmnopqrstuvwx');
    assert.ok(!out.text.includes('abcdefghijklmnopqrstuvwx'));
    assert.ok(out.text.includes('[REDACTED:anthropic_key#'));
  });

  test('私钥块整体被替换', () => {
    const r = compileRedact({ mode: 'both' });
    const pem = '-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----';
    const out = r.redactString(pem);
    assert.ok(!out.text.includes('MIIabc'));
  });

  test('JWT 被替换', () => {
    const r = compileRedact({ mode: 'both' });
    const out = r.redactString('Authorization: eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U');
    assert.ok(!out.text.includes('dozjgNryP4J3jVmNHl0w5N'));
  });

  test('赋值型密钥只替换值部分，保留上下文', () => {
    const r = compileRedact({ mode: 'both' });
    const out = r.redactString('DATABASE_PASSWORD=hunter2hunter2');
    assert.ok(out.text.startsWith('DATABASE_PASSWORD='));
    assert.ok(!out.text.includes('hunter2hunter2'));
  });

  test('URL 内嵌口令被替换', () => {
    const r = compileRedact({ mode: 'both' });
    const out = r.redactString('clone https://user:s3cret@github.com/org/repo.git');
    assert.ok(!out.text.includes('s3cret'));
  });

  test('稳定指纹：同一密钥得到同一 token', () => {
    const r = compileRedact({ mode: 'both' });
    const a = r.redactString('sk-ant-abcdefghijklmnopqrstuvwx').text;
    const b = r.redactString('other sk-ant-abcdefghijklmnopqrstuvwx').text;
    assert.equal(a.slice(a.indexOf('[')), b.slice(b.indexOf('[')));
    assert.notEqual(fingerprint('a'), fingerprint('b'));
  });
});

describe('自定义规则与模式', () => {
  test('自定义 pattern 生效', () => {
    const r = compileRedact({ mode: 'both', patterns: [{ name: 'internal_token', re: 'INTERNAL-[A-Za-z0-9]{8,}' }] });
    const out = r.redactString('token INTERNAL-9F8E7D6C5B end');
    assert.ok(!out.text.includes('9F8E7D6C5B'));
    assert.equal(out.hits[0].name, 'internal_token');
  });

  test('disabled 可以关掉内置检测器', () => {
    const r = compileRedact({ mode: 'both', disabled: ['openai_key'] });
    const out = r.redactString('sk-abcdefghijklmnopqrstuvwx');
    assert.ok(out.text.includes('abcdefghijklmnopqrstuvwx'));
  });

  test('mode 控制脱敏方向', () => {
    const r = compileRedact({ mode: 'args' });
    assert.equal(r.shouldRedactArgs, true);
    assert.equal(r.shouldRedactResult, false);
  });

  test('addLiteral 运行时追加明文规则', () => {
    const r = compileRedact({ mode: 'both' });
    r.addLiteral('secret:demo', 'my-super-secret-value');
    const out = r.redactString('token is my-super-secret-value here');
    assert.ok(!out.text.includes('my-super-secret-value'));
  });

  test('redactDeep 递归处理嵌套结构', () => {
    const r = compileRedact({ mode: 'both' });
    const out = r.redactDeep({ content: [{ type: 'text', text: 'sk-ant-abcdefghijklmnopqrstuvwx' }] });
    assert.ok(!JSON.stringify(out.value).includes('abcdefghijklmnopqrstuvwx'));
  });
});

test('内置检测器名称唯一', () => {
  const names = BUILTIN_DETECTORS.map((d) => d.name);
  assert.equal(new Set(names).size, names.length);
});
