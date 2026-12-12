/**
 * Unicode / 编码归一化层（纯叶子模块：零内部 import）。
 *
 * 存在的理由：v0.1.0 的路径检查直接对原始字符串做 path.resolve，
 * 于是「同一个路径的等价表示」可以整类绕过范围检查。本模块把所有
 * 等价表示折叠成规范形式，让下游检查看到的是同一个东西。
 *
 * 处理顺序（顺序本身是设计的一部分）：
 *   1. bidi 控制符  → 单独标记（不是普通不可见字符，它们是"显示欺骗"）
 *   2. 零宽/不可见  → 剔除
 *   3. percent 解码 → 递归到收敛（防双重编码）
 *   4. NFKC 归一     → 全角/兼容字符折叠
 *   5. 分隔符归一    → 反斜杠转正斜杠、折叠重复斜杠
 *
 * 每一步都记录"改了什么"，报告里要能说清为什么这条路径被判违规。
 */

/** bidi 控制符：会改变人眼看到的字符顺序，但字符本身不承载语义。 */
export const BIDI_CONTROLS = new Set([
  '\u202a', // LEFT-TO-RIGHT EMBEDDING
  '\u202b', // RIGHT-TO-LEFT EMBEDDING
  '\u202c', // POP DIRECTIONAL FORMATTING
  '\u202d', // LEFT-TO-RIGHT OVERRIDE
  '\u202e', // RIGHT-TO-LEFT OVERRIDE
  '\u2066', // LEFT-TO-RIGHT ISOLATE
  '\u2067', // RIGHT-TO-LEFT ISOLATE
  '\u2068', // FIRST STRONG ISOLATE
  '\u2069', // POP DIRECTIONAL ISOLATE
  '\u200e', // LEFT-TO-RIGHT MARK
  '\u200f', // RIGHT-TO-LEFT MARK
]);

/**
 * 零宽 / 不可见但无显示宽度的字符。
 * 注意 U+00AD SOFT HYRPHEN 也在列——它在旧式文本里很常见，
 * 但也常被用来把 `..` 拆开绕过检查。
 */
export const ZERO_WIDTH = new Set([
  '\u200b', // ZERO WIDTH SPACE
  '\u200c', // ZERO WIDTH NON-JOINER
  '\u200d', // ZERO WIDTH JOINER
  '\u2060', // WORD JOINER
  '\u2061', // FUNCTION APPLICATION
  '\u2062', // INVISIBLE TIMES
  '\u2063', // INVISIBLE SEPARATOR
  '\u2064', // INVISIBLE PLUS
  '\ufeff', // ZERO WIDTH NO-BREAK SPACE (BOM)
  '\u00ad', // SOFT HYPHEN
  '\u180e', // MONGOLIAN VOWEL SEPARATOR
]);

/** 会被 NFKC 折叠成 ASCII 的典型全角字符（用于报告，不用于改写）。 */
const FULLWIDTH_START = 0xff01;
const FULLWIDTH_END = 0xff5e;

/**
 * 递归 percent 解码的上限。
 * 超过上限说明存在套娃编码，此时返回 truncated=true ——
 * 调用方必须报告"无法完全解码"，不能假装归一化干净了。
 */
export const MAX_DECODE_ROUNDS = 4;

/** 单次 percent 解码。保留非法转义原样。 */
function decodePercentOnce(text) {
  return text.replace(/%([0-9A-Fa-f]{2})/g, (match, hex) => {
    const code = parseInt(hex, 16);
    // 只解码 ASCII 范围内的字节：解码成多字节 UTF-8 会破坏字符串语义，
    // 而路径绕过场景里 %2e %2f %5c %00 等全在 ASCII 内。
    if (code > 0x7f) return match;
    return String.fromCharCode(code);
  });
}

/**
 * percent 解码到收敛。
 * @returns {{text: string, rounds: number, truncated: boolean}}
 */
export function decodePercent(text, maxRounds = MAX_DECODE_ROUNDS) {
  let current = String(text);
  let rounds = 0;
  let truncated = false;
  for (;;) {
    const next = decodePercentOnce(current);
    if (next === current) break;
    rounds += 1;
    current = next;
    if (rounds >= maxRounds) {
      // 再解一次看看是否还会变；会变说明还有更深的一层。
      const deeper = decodePercentOnce(current);
      if (deeper !== current) truncated = true;
      break;
    }
  }
  return { text: current, rounds, truncated };
}

/**
 * 抽取并标记 bidi 控制符（不移除，单独交给调用方告警）。
 * @returns {{positions: number[], chars: string[]}}
 */
export function findBidiControls(text) {
  const positions = [];
  const chars = [];
  const s = String(text);
  for (let i = 0; i < s.length; i += 1) {
    if (BIDI_CONTROLS.has(s[i])) {
      positions.push(i);
      chars.push(s[i]);
    }
  }
  return { positions, chars };
}

/**
 * 剔除零宽 / 不可见字符。
 * @returns {{text: string, removed: number}}
 */
export function stripZeroWidth(text) {
  const s = String(text);
  let out = '';
  let removed = 0;
  for (const ch of s) {
    if (ZERO_WIDTH.has(ch)) {
      removed += 1;
      continue;
    }
    out += ch;
  }
  return { text: out, removed };
}

/**
 * NFKC 归一：全角 → 半角、兼容字符 → 标准形式。
 * NFKC 而不是 NFD/NFC——我们要的是"折叠"而非"分解"。
 */
export function nfkc(text) {
  return String(text).normalize('NFKC');
}

/**
 * 分隔符归一：反斜杠 → 正斜杠、折叠重复斜杠。
 *
 * scheme 前缀必须**单独拆出来处理**：`file:///etc/passwd` 的三个斜杠里，
 * 前两个属于 scheme，第三个才是路径分隔符。用"前导字符组"的写法
 * （`/(^|[^:])\/{2,}/`）在前导字符本身就是斜杠时会失效，
 * 把 `file:///` 压成 `file://`——URL 语义直接变了。
 */
export function normalizeSeparators(text) {
  const s = String(text).replace(/\\/g, '/');
  const schemeMatch = s.match(/^([A-Za-z][A-Za-z0-9+.-]*:\/\/)(.*)$/s);
  if (schemeMatch) {
    const [, scheme, rest] = schemeMatch;
    return `${scheme}${rest.replace(/\/{2,}/g, '/')}`;
  }
  return s.replace(/\/{2,}/g, '/');
}

/**
 * 全量归一化。
 *
 * @param {string} input
 * @param {object} [opts]
 * @param {boolean} [opts.decodePercent=true] 是否做 percent 解码
 * @param {boolean} [opts.stripBidi=true] 是否剔除 bidi 控制符
 * @param {number} [opts.maxRounds=MAX_DECODE_ROUNDS]
 * @returns {{
 *   text: string,
 *   original: string,
 *   changed: boolean,
 *   bidi: {positions: number[], chars: string[]},
 *   zeroWidthRemoved: number,
 *   decodedRounds: number,
 *   decodeTruncated: boolean,
 *   steps: string[]
 * }}
 */
export function normalize(input, opts = {}) {
  const {
    decodePercent: doDecode = true,
    stripBidi = true,
    maxRounds = MAX_DECODE_ROUNDS,
  } = opts;

  const original = String(input);
  const steps = [];
  let text = original;

  const bidi = findBidiControls(text);
  if (bidi.positions.length > 0) steps.push(`bidi:${bidi.positions.length}`);

  if (stripBidi && bidi.positions.length > 0) {
    let out = '';
    for (const ch of text) out += BIDI_CONTROLS.has(ch) ? '' : ch;
    text = out;
    steps.push('strip-bidi');
  }

  const zw = stripZeroWidth(text);
  if (zw.removed > 0) {
    text = zw.text;
    steps.push(`strip-zero-width:${zw.removed}`);
  }

  let decodedRounds = 0;
  let decodeTruncated = false;
  if (doDecode) {
    const dec = decodePercent(text, maxRounds);
    text = dec.text;
    decodedRounds = dec.rounds;
    decodeTruncated = dec.truncated;
    if (dec.rounds > 0) steps.push(`percent-decode:${dec.rounds}`);
    if (dec.truncated) steps.push('percent-decode-truncated');
  }

  const folded = nfkc(text);
  if (folded !== text) steps.push('nfkc');
  text = folded;

  const seps = normalizeSeparators(text);
  if (seps !== text) steps.push('separators');
  text = seps;

  return {
    text,
    original,
    changed: text !== original,
    bidi,
    zeroWidthRemoved: zw.removed,
    decodedRounds,
    decodeTruncated,
    steps,
  };
}

/**
 * 判断字符串是否含全角 ASCII（用于报告；全角本身不是违规，只是提示）。
 */
export function hasFullwidth(text) {
  const s = String(text);
  for (const ch of s) {
    const code = ch.codePointAt(0);
    if (code >= FULLWIDTH_START && code <= FULLWIDTH_END) return true;
  }
  return false;
}

/**
 * 把归一化结果压成一句人类可读的说明。
 */
export function describeNormalization(result) {
  if (!result.changed && result.bidi.positions.length === 0) return '输入已是规范形式';
  const parts = [];
  if (result.bidi.positions.length > 0) parts.push(`含 ${result.bidi.positions.length} 个 bidi 控制符`);
  if (result.zeroWidthRemoved > 0) parts.push(`剔除 ${result.zeroWidthRemoved} 个零宽字符`);
  if (result.decodedRounds > 0) parts.push(`percent 解码 ${result.decodedRounds} 轮`);
  if (result.decodeTruncated) parts.push('解码已达深度上限，无法完全展开');
  return parts.join('，');
}
