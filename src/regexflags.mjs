/**
 * 内联标志（inline flag）翻译器。
 *
 * JavaScript 的 RegExp 不支持 `(?i)` / `(?i:...)` 写法——RegExp Modifiers 提案
 * （`(?ims-ims:...)`）在 Node 22 自带的 V8 上尚未落地，写 `(?i)` 会直接抛
 * `Invalid group`。但策略文件里写 `(?i)rm\s+-rf` 这种很自然，也方便用户从
 * 其他工具的规则集里直接抄过来，所以这里在构造 RegExp 之前把它翻译掉。
 *
 * 支持三种写法：
 *   1) 前导全局标志  `(?i)abc`      → flags='i'，source='abc'
 *   2) 作用域标志    `(?i:abc)`     → `(?:[aA][bB][cC])`，组内字母展开成大小写字符类
 *   3) 混合          `(?i)(?m:abc)` → 两者同时生效
 *
 * 已知边界（有意为之，不做过度承诺）：
 *   - 作用域标志只对 ASCII 做大小写折叠，不处理 Unicode 等价大小写（如 'K'/'K'）。
 *   - 作用域里的 `m`（多行）/ `s`（点号匹配换行）语义不精确：会被提升为全局标志，
 *     也就是整个 pattern 都按多行/单行处理。实际策略里这两种很少与作用域混用。
 */

/** 允许出现在作用域修饰符里的标志。 */
const SCOPED_FLAGS = 'ims';

/** 可以作为全局前置标志出现的字符。 */
const GLOBAL_FLAG_CHARS = /^[dgimsuvy]*$/;

const isAsciiLetter = (ch) =>
  typeof ch === 'string' && ch.length === 1 && /[A-Za-z]/.test(ch);

/**
 * 翻译内联标志语法。
 *
 * @param {string} source 原始正则
 * @param {string} flags  调用方显式给的标志（如 rule.flags）
 * @returns {{source: string, flags: string}} 可直接交给 new RegExp 的参数
 */
export function translateInlineFlags(source, flags = '') {
  let src = String(source);
  let fl = String(flags ?? '');

  // 1) 剥离前导的 (?flags) —— 这些是全局标志
  for (;;) {
    const m = /^\(\?([A-Za-z]+)\)/.exec(src);
    if (!m) break;
    const inline = m[1];
    // (?<name> 这类命名组以 '<' 开头，不会走到这里；这里只认合法标志字母
    if (!GLOBAL_FLAG_CHARS.test(inline)) break;
    for (const f of inline) {
      if (!fl.includes(f)) fl += f;
    }
    src = src.slice(m[0].length);
  }

  // 2) 展开作用域标志
  const extra = new Set();
  const out = transform(src, false, extra);
  for (const f of extra) {
    if (!fl.includes(f)) fl += f;
  }

  // Unicode 属性转义（\p{...} / \P{...} / \u{...}）只有在 u 标志下才生效；
  // 用户从 PCRE/Python 抄来的正则常常忘了写 u，这里补上。
  if (!fl.includes('u') && /\\[pP]\{/.test(out)) fl += 'u';

  return { source: out, flags: fl };
}

/**
 * 扫描并重写 src。
 * @param {string} src 待处理片段
 * @param {boolean} ci 当前片段是否处于"忽略大小写"作用域
 * @param {Set<string>} extra 收集需要提升为全局的标志
 */
function transform(src, ci, extra) {
  let out = '';
  let i = 0;

  while (i < src.length) {
    const ch = src[i];

    // 转义序列：整体复制，避免把 \p{L} 里的字母展开掉
    if (ch === '\\') {
      const m = /^\\(?:p\{[^}]*\}|P\{[^}]*\}|k<[^>]*>|u\{[^}]*\}|u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|c[A-Za-z])/.exec(
        src.slice(i)
      );
      if (m) {
        out += m[0];
        i += m[0].length;
        continue;
      }
      out += ch + (src[i + 1] ?? '');
      i += 2;
      continue;
    }

    // 字符类：类里的范围要补全成双份，类里的字母同样要展开
    if (ch === '[') {
      const end = findClassEnd(src, i);
      if (end === -1) {
        out += ch;
        i += 1;
        continue;
      }
      const body = src.slice(i + 1, end);
      out += '[' + (ci ? expandClassBody(body) : body) + ']';
      i = end + 1;
      continue;
    }

    if (ch === '(') {
      // 命名捕获组 (?<name>：组名里的字母不能展开
      const named = /^\(\?<[^=!][^>]*>/.exec(src.slice(i));
      if (named) {
        out += named[0];
        i += named[0].length;
        continue;
      }

      // 作用域修饰符 (?i:...) / (?m:...) / (?-i:...)
      const scoped = /^\(\?([A-Za-z]*)(?:-([A-Za-z]+))?:/.exec(src.slice(i));
      if (scoped) {
        const enable = scoped[1] ?? '';
        const disable = scoped[2] ?? '';
        const usable = [...enable].filter((f) => SCOPED_FLAGS.includes(f)).join('');
        if (usable || disable) {
          const close = findGroupEnd(src, i);
          if (close !== -1) {
            const inner = src.slice(i + scoped[0].length, close);
            if (usable.includes('m')) extra.add('m');
            if (usable.includes('s')) extra.add('s');
            // 显式关闭 i 的子作用域即使父作用域是忽略大小写的，也要区分大小写
            const childCi = usable.includes('i')
              ? true
              : ci && !disable.includes('i');
            out += '(?:' + transform(inner, childCi, extra) + ')';
            i = close + 1;
            continue;
          }
        }
      }

      out += ch;
      i += 1;
      continue;
    }

    // 作用域内的 ASCII 字母 → 大小写字符类
    if (ci && isAsciiLetter(ch)) {
      out += '[' + ch.toLowerCase() + ch.toUpperCase() + ']';
      i += 1;
      continue;
    }

    out += ch;
    i += 1;
  }

  return out;
}

/**
 * 找到字符类起始 '[' 对应的结束 ']'（返回下标）。找不到返回 -1。
 * 规则：转义要跳过；'[' 或 '[^' 之后的第一个 ']' 是字面量。
 */
function findClassEnd(src, start) {
  let i = start + 1;
  if (src[i] === '^') i += 1;
  if (src[i] === ']') i += 1;
  while (i < src.length) {
    const ch = src[i];
    if (ch === '\\') {
      i += 2;
      continue;
    }
    if (ch === ']') return i;
    i += 1;
  }
  return -1;
}

/**
 * 找到与 openIdx 处 '(' 配对的 ')'（返回下标）。找不到返回 -1。
 */
function findGroupEnd(src, openIdx) {
  let depth = 0;
  let i = openIdx;
  while (i < src.length) {
    const ch = src[i];
    if (ch === '\\') {
      i += 2;
      continue;
    }
    if (ch === '[') {
      const end = findClassEnd(src, i);
      if (end === -1) return -1;
      i = end + 1;
      continue;
    }
    if (ch === '(') {
      depth += 1;
      i += 1;
      continue;
    }
    if (ch === ')') {
      depth -= 1;
      if (depth === 0) return i;
      i += 1;
      continue;
    }
    i += 1;
  }
  return -1;
}

/**
 * 把字符类主体展开成大小写无关的形式：
 *   a-z  → a-zA-Z      abc → aAbBcC      A-Z → a-zA-Z
 */
function expandClassBody(body) {
  let out = '';
  let i = 0;

  while (i < body.length) {
    const ch = body[i];

    if (ch === '\\') {
      out += body.slice(i, i + 2);
      i += 2;
      continue;
    }

    // 范围 a-z
    if (body[i + 1] === '-' && i + 2 < body.length) {
      const start = ch;
      const end = body[i + 2];
      if (isAsciiLetter(start) && isAsciiLetter(end)) {
        const lo = start.toLowerCase();
        const hi = end.toLowerCase();
        out += `${lo}-${hi}${lo.toUpperCase()}-${hi.toUpperCase()}`;
        i += 3;
        continue;
      }
      out += body.slice(i, i + 3);
      i += 3;
      continue;
    }

    // 注意：这里已经在字符类内部，不能再加中括号
    if (isAsciiLetter(ch)) {
      out += ch.toLowerCase() + ch.toUpperCase();
      i += 1;
      continue;
    }

    out += ch;
    i += 1;
  }

  return out;
}
