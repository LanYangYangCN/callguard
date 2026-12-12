import assert from 'node:assert/strict';
import { test, describe } from 'node:test';
import { translateInlineFlags } from '../src/regexflags.mjs';

describe('前导全局标志', () => {
  test('(?i) 被翻译成 flags=i', () => {
    const r = translateInlineFlags('(?i)abc');
    assert.equal(r.source, 'abc');
    assert.equal(r.flags, 'i');
    assert.ok(new RegExp(r.source, r.flags).test('ABC'));
  });

  test('多个前导标志可以叠加', () => {
    const r = translateInlineFlags('(?i)(?m)^abc$');
    assert.equal(r.source, '^abc$');
    assert.equal(r.flags, 'im');
  });

  test('调用方显式给的标志与内联标志去重', () => {
    const r = translateInlineFlags('(?i)abc', 'i');
    assert.equal(r.flags, 'i');
  });

  test('没有内联标志时原样返回', () => {
    const r = translateInlineFlags('a+b');
    assert.equal(r.source, 'a+b');
    assert.equal(r.flags, '');
  });
});

describe('作用域标志', () => {
  test('(?i:...) 组内字母展开成大小写字符类', () => {
    const r = translateInlineFlags('(?i:abc)');
    assert.equal(r.source, '(?:[aA][bB][cC])');
    const re = new RegExp(r.source, r.flags);
    assert.ok(re.test('ABC'));
    assert.ok(re.test('abc'));
    assert.ok(!re.test('abd'));
  });

  test('作用域只影响组内，组外仍然区分大小写', () => {
    const r = translateInlineFlags('(?i:abc)def');
    const re = new RegExp(r.source, r.flags);
    assert.ok(re.test('ABCdef'));
    assert.ok(!re.test('ABCDEF'));
  });

  test('字符类里的范围补全成双份', () => {
    const r = translateInlineFlags('(?i:[a-z]+)');
    const re = new RegExp(r.source, r.flags);
    assert.ok(re.test('ABC'));
    assert.ok(re.test('abc'));
    // 锚定后验证：数字不该被 [a-z] 吃掉
    assert.ok(!new RegExp(`^(?:${r.source})$`, r.flags).test('abc1'));
  });

  test('字符类里的单个字母也展开', () => {
    const r = translateInlineFlags('(?i:[abc])');
    const re = new RegExp(r.source, r.flags);
    assert.ok(re.test('B'));
    assert.ok(!re.test('d'));
  });

  test('否定字符类同样补全', () => {
    const r = translateInlineFlags('(?i:[^a-z]+)');
    const re = new RegExp(r.source, r.flags);
    assert.ok(re.test('123'));
    // [^a-z] 在 i 语义下同样排除大写，展开后必须保持一致
    assert.ok(!re.test('ABC'));
    assert.ok(!re.test('a'));
  });

  test('命名捕获组的名字不被展开', () => {
    const r = translateInlineFlags('(?i:(?<myGroup>abc))');
    assert.ok(r.source.includes('(?<myGroup>'));
    const re = new RegExp(r.source, r.flags);
    const m = re.exec('ABC');
    assert.equal(m.groups.myGroup, 'ABC');
  });

  test('嵌套作用域内层可覆盖', () => {
    // (?-i:B) 表示组内恢复大小写敏感，所以只匹配大写 B
    const r = translateInlineFlags('(?i:a(?-i:B)c)');
    const re = new RegExp(r.source, r.flags);
    assert.ok(re.test('ABC'));
    assert.ok(!re.test('AbC'));
  });

  test('作用域内的分组与反向引用编号保持不变', () => {
    const r = translateInlineFlags('(?i:(a)(b))\\1');
    const re = new RegExp(r.source, r.flags);
    const m = re.exec('AbA');
    assert.equal(m[1], 'A');
    assert.equal(m[2], 'b');
    // \1 在作用域之外，保持大小写敏感
    assert.equal(re.test('Aba'), false);
  });

  test('量词作用在展开后的字符类上', () => {
    const r = translateInlineFlags('(?i:ab)+');
    const re = new RegExp(r.source, r.flags);
    assert.ok(re.test('ABABAB'));
  });

  test('Unicode 属性转义不被破坏', () => {
    const r = translateInlineFlags('(?i:\\p{L}+)');
    const re = new RegExp(r.source, r.flags);
    assert.ok(re.test('中文'));
  });

  test('嵌套普通分组里的字母同样展开', () => {
    const r = translateInlineFlags('(?i:(foo)bar)');
    const re = new RegExp(r.source, r.flags);
    assert.ok(re.test('FOOBAR'));
  });
});

describe('与真实正则语义一致', () => {
  test('翻译后的匹配结果与原生 i 标志一致', () => {
    const native = new RegExp('abc', 'i');
    const translated = translateInlineFlags('(?i:abc)');
    const re = new RegExp(translated.source, translated.flags);
    for (const s of ['abc', 'ABC', 'AbC', 'abd', 'xabc']) {
      assert.equal(re.test(s), native.test(s), `输入: ${s}`);
    }
  });

  test('翻译后的匹配结果与原生 i 标志一致（带字符类）', () => {
    const native = new RegExp('[a-z]{3}_[0-9]+', 'i');
    const translated = translateInlineFlags('(?i:[a-z]{3}_[0-9]+)');
    const re = new RegExp(translated.source, translated.flags);
    for (const s of ['abc_123', 'ABC_123', 'AbC_123', 'abcd_123', 'abc_']) {
      assert.equal(re.test(s), native.test(s), `输入: ${s}`);
    }
  });
});
