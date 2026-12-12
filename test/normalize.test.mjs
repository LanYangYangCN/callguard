/**
 * Unicode / 编码归一化层测试。
 *
 * 对应调研日报 §3 的 8 个绕过：这些用例就是那 8 个绕过的回归防线。
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import {
  normalize,
  decodePercent,
  stripZeroWidth,
  findBidiControls,
  nfkc,
  normalizeSeparators,
  hasFullwidth,
  describeNormalization,
  BIDI_CONTROLS,
  ZERO_WIDTH,
  MAX_DECODE_ROUNDS,
} from '../src/normalize.mjs';

test('percent 解码', async (t) => {
  await t.test('解码单层 %2e%2e', () => {
    const r = decodePercent('%2e%2e/%2e%2e');
    assert.equal(r.text, '../..');
    assert.equal(r.rounds, 1);
  });

  await t.test('递归解码双重编码', () => {
    const r = decodePercent('%252e%252e');
    assert.equal(r.text, '..');
    assert.equal(r.rounds, 2);
  });

  await t.test('保留非 ASCII 字节（避免破坏多字节语义）', () => {
    const r = decodePercent('%E4%B8%AD');
    assert.equal(r.text, '%E4%B8%AD');
  });

  await t.test('非法转义原样保留', () => {
    const r = decodePercent('%zz%2e');
    assert.equal(r.text, '%zz.');
  });

  await t.test('达到深度上限时标记 truncated', () => {
    // 四层编码：%252525252e
    const r = decodePercent('%2525252525252e', 2);
    assert.equal(r.truncated, true);
  });

  await t.test('MAX_DECODE_ROUNDS 是正整数', () => {
    assert.ok(Number.isInteger(MAX_DECODE_ROUNDS));
    assert.ok(MAX_DECODE_ROUNDS > 0);
  });
});

test('零宽字符剔除', async (t) => {
  await t.test('剔除 U+200B', () => {
    const r = stripZeroWidth('..\u200b/../etc');
    assert.equal(r.text, '../../etc');
    assert.equal(r.removed, 1);
  });

  await t.test('剔除软连字符 U+00AD', () => {
    const r = stripZeroWidth('..\u00ad/');
    assert.equal(r.removed, 1);
    assert.equal(r.text, '../');
  });

  await t.test('正常文本不受影响', () => {
    const r = stripZeroWidth('hello world');
    assert.equal(r.removed, 0);
    assert.equal(r.text, 'hello world');
  });

  await t.test('ZERO_WIDTH 集合不含可见字符', () => {
    for (const ch of ZERO_WIDTH) {
      assert.ok(ch.codePointAt(0) > 0x7f, `${ch} 应为非 ASCII`);
      assert.ok(!/[A-Za-z0-9]/.test(ch), `${ch} 不应是字母数字`);
    }
  });
});

test('bidi 控制符识别', async (t) => {
  await t.test('检出 RTL override U+202E', () => {
    const r = findBidiControls('safe\u202egnp.exe');
    assert.equal(r.positions.length, 1);
    assert.equal(r.chars[0], '\u202e');
  });

  await t.test('正常文本无命中', () => {
    assert.equal(findBidiControls('hello').positions.length, 0);
  });

  await t.test('BIDI_CONTROLS 不含普通字符', () => {
    for (const ch of BIDI_CONTROLS) {
      assert.ok(ch.codePointAt(0) > 0x7f);
    }
  });
});

test('NFKC 折叠', async (t) => {
  await t.test('全角句点折叠成 ASCII 句点', () => {
    assert.equal(nfkc('．．'), '..');
  });

  await t.test('全角字母折叠成半角', () => {
    assert.equal(nfkc('ＡＢＣ'), 'ABC');
  });

  await t.test('hasFullwidth 检测全角', () => {
    assert.equal(hasFullwidth('．．'), true);
    assert.equal(hasFullwidth('..'), false);
  });
});

test('分隔符归一', async (t) => {
  await t.test('反斜杠转正斜杠', () => {
    assert.equal(normalizeSeparators('a\\b\\c'), 'a/b/c');
  });

  await t.test('折叠重复斜杠', () => {
    assert.equal(normalizeSeparators('/a//b'), '/a/b');
  });

  await t.test('保留 file:// 的三斜杠', () => {
    assert.equal(normalizeSeparators('file:///etc/passwd'), 'file:///etc/passwd');
  });
});

test('normalize 全流程', async (t) => {
  await t.test('已是规范形式时 changed=false', () => {
    const r = normalize('/workspace/proj/a.txt');
    assert.equal(r.changed, false);
    assert.equal(r.text, '/workspace/proj/a.txt');
  });

  await t.test('组合载荷：percent + 全角 + 零宽一次归一', () => {
    // %252e%252e（双重编码的 ..）+ 全角 + 零宽
    const payload = '%252e%252e／．．\u200b';
    const r = normalize(payload);
    assert.equal(r.changed, true);
    assert.ok(!r.text.includes('%2e'));
    assert.ok(!r.text.includes('．'));
    assert.ok(!r.text.includes('\u200b'));
  });

  await t.test('bidi 控制符被单独标记（不只是剔除）', () => {
    const r = normalize('safe\u202egnp');
    assert.equal(r.bidi.positions.length, 1);
    assert.ok(r.steps.includes('bidi:1'));
  });

  await t.test('steps 记录了发生过的变形', () => {
    const r = normalize('a%2Eb');
    assert.ok(r.steps.some((s) => s.startsWith('percent-decode')));
  });

  await t.test('describeNormalization 对未变更输入给固定文案', () => {
    assert.equal(describeNormalization(normalize('abc')), '输入已是规范形式');
  });

  await t.test('describeNormalization 提到解码轮数', () => {
    const d = describeNormalization(normalize('%2e%2e'));
    assert.ok(d.includes('percent 解码'));
  });

  await t.test('decodePercent=false 时不做解码', () => {
    const r = normalize('%2e%2e', { decodePercent: false });
    assert.equal(r.text, '%2e%2e');
  });

  await t.test('stripBidi=false 时保留 bidi 控制符', () => {
    const r = normalize('a\u202eb', { stripBidi: false });
    assert.ok(r.text.includes('\u202e'));
    assert.equal(r.bidi.positions.length, 1);
  });
});
