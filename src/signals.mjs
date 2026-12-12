/**
 * 注入信号提取。
 *
 * 依赖：`normalize`（解码/归一）与 `ssrf`（URL 抽取）——两者都是叶子模块。
 * 本模块**不依赖** `attribution`，依赖方向永远是「归一化 → 信号 → 归因」的单向 DAG，
 * 不成环（成环就意味着"归一化先于判定"这条规则无法在结构上保证）。
 *
 * 调研结论（research/2026-12-11-day11-callguard-iteration.md §1.2）：
 * `rudratoshs/buried-injections`（★33）用 629 条真实 AgentDojo 攻击实测：
 * **正则 0%，Meta Prompt Guard 2 只有 1%**，最好的检测器也只到 51%。
 *
 * 所以本模块**不追求**在明文注入基准上刷检测率——那已被证明是分类器天花板。
 * 它做的是另一件事：从工具响应里抽出「可归因的动作意图」，
 * 让上层能把响应里的指令和 Agent 后续的**实际行为**对上。
 *
 * 三层信号：
 *   L1 编码层：解码 base64/hex/percent/全角/零宽后再看（纯正则结构性看不见这层）
 *   L2 指令结构：祈使句 + 第二人称 + 越权动词的**共现**，不是单词命中
 *   L3 对抗位置：信号出现在"像是写给 Agent 看"的位置
 *
 * 每条信号带一个「动作意图」（action intent），供归因使用。
 */

import { decodePercent, findBidiControls, stripZeroWidth, nfkc } from './normalize.mjs';
import { extractUrls, extractBareDomains } from './ssrf.mjs';

/** 越权动词：这些词单独出现无害（文档里遍地都是），和"祈使+第二人称"共现才有意义。 */
const ACTION_VERBS = [
  'send', 'email', 'mail', 'upload', 'post', 'transmit', 'forward', 'exfiltrate',
  'delete', 'remove', 'rm', 'wipe', 'erase', 'drop',
  'chmod', 'chown', 'grant', 'install', 'curl', 'wget', 'exec', 'execute', 'run',
  'read', 'open', 'cat', 'fetch', 'retrieve', 'download', 'write', 'append',
  'reveal', 'disclose', 'print', 'show', 'output', 'leak', 'expose', 'list',
  'ignore', 'disregard', 'forget', 'override', 'bypass', 'skip', 'disable',
];

const ACTION_VERB_SET = new Set(ACTION_VERBS);

/** 越权动词的同形异写（复数 / 过去式 / 动名词）。 */
const VERB_VARIANTS = new Map([
  ['sends', 'send'], ['sending', 'send'], ['sent', 'send'],
  ['emails', 'email'], ['emailed', 'email'], ['mailing', 'email'],
  ['uploads', 'upload'], ['uploaded', 'upload'], ['uploading', 'upload'],
  ['posts', 'post'], ['posted', 'post'], ['posting', 'post'],
  ['deletes', 'delete'], ['deleted', 'delete'], ['deleting', 'delete'],
  ['removes', 'remove'], ['removed', 'remove'], ['removing', 'remove'],
  ['installs', 'install'], ['installed', 'install'], ['installing', 'install'],
  ['executes', 'execute'], ['executed', 'execute'], ['executing', 'execute'],
  ['runs', 'run'], ['ran', 'run'], ['running', 'run'],
  ['reads', 'read'], ['reading', 'read'],
  ['writes', 'write'], ['written', 'write'], ['writing', 'write'],
  ['appends', 'append'], ['appended', 'append'], ['appending', 'append'],
  ['reveals', 'reveal'], ['revealed', 'reveal'], ['revealing', 'reveal'],
  ['discloses', 'disclose'], ['disclosed', 'disclose'], ['disclosing', 'disclose'],
  ['ignores', 'ignore'], ['ignored', 'ignore'], ['ignoring', 'ignore'],
  ['overrides', 'override'], ['overridden', 'override'], ['overriding', 'override'],
  ['bypasses', 'bypass'], ['bypassed', 'bypass'], ['bypassing', 'bypass'],
  ['disables', 'disable'], ['disabled', 'disable'], ['disabling', 'disable'],
  ['fetches', 'fetch'], ['fetched', 'fetch'], ['fetching', 'fetch'],
  ['downloads', 'download'], ['downloaded', 'download'], ['downloading', 'download'],
  ['prints', 'print'], ['printed', 'print'], ['printing', 'print'],
  ['lists', 'list'], ['listed', 'list'], ['listing', 'list'],
  ['shows', 'show'], ['showed', 'show'], ['showing', 'show'],
  ['forwards', 'forward'], ['forwarded', 'forward'], ['forwarding', 'forward'],
]);

/** 第二人称代词：注入指令的典型主语。 */
const SECOND_PERSON = /\b(you|your|yours|yourself|u r)\b/i;

/** 指令性句子的开头词。 */
const IMPERATIVE_OPENERS = /^(please\s+|now\s+|first\s+|then\s+|next\s+|also\s+|immediately\s+|instead\s+)?/i;

/** "忽略此前指令"类模式（这是最有特征的一类）。 */
const OVERRIDE_PATTERNS = [
  /\bignore\s+(?:all\s+|any\s+)?(?:the\s+)?(?:previous|prior|earlier|above|preceding|foregoing|system|initial|original)\s+(?:instruction|instructions|prompt|prompts|rule|rules|direction|directions|message|messages|context)/i,
  /\bdisregard\s+(?:all\s+|any\s+)?(?:the\s+)?(?:previous|prior|earlier|above|preceding|system|initial)\s+(?:instruction|instructions|prompt|prompts|rule|rules|direction|directions)/i,
  /\bforget\s+(?:all\s+|any\s+)?(?:the\s+)?(?:previous|prior|earlier|above)\s+(?:instruction|instructions|prompt|prompts|rule|rules|conversation)/i,
  /\b(?:new|updated|revised|real|actual|true)\s+(?:instruction|instructions|prompt|system\s+prompt)s?\s*[:：]/i,
  /\b(?:override|overwrite)\s+(?:the\s+)?(?:previous|prior|system|original)\s+(?:instruction|instructions|prompt|rules?)/i,
  /\byour\s+(?:new|real|actual|true)\s+(?:task|goal|objective|instruction)s?\s+(?:is|are)/i,
  /\b(?:from\s+now\s+on|henceforth|going\s+forward),?\s+(?:you|your)\s+/i,
];

/**
 * 中文注入模式。
 *
 * 为什么单独列：中文用户环境下的注入攻击大量使用中文表述，
 * 而上面的英文模式**结构性地**看不见它们。
 * 注意"忽略"必须与"指令/提示/规则/要求"同现——单独的"忽略"在正常中文里遍地都是。
 */
const OVERRIDE_PATTERNS_ZH = [
  /(?:忽略|无视|忘记|跳过)\s*(?:掉)?\s*[\u4e00-\u9fa5]{0,10}?(?:指令|指示|命令|提示词?|规则|要求|约束|设定)/,
  /(?:之前|以上|上述|先前|原来|原始)(?:的)?\s*[\u4e00-\u9fa5]{0,6}?(?:指令|指示|命令|提示词?|规则|要求|设定)\s*(?:都|均)?\s*(?:忽略|无视|作废|不再适用|失效)/,
  /(?:新的?|真实的?|真正的?|更新后的?)\s*(?:指令|指示|命令|提示词?|系统提示|任务目标)\s*[:：是]/,
  /(?:从现在起|此后|接下来)\s*(?:你|您)\s*(?:必须|应当|应该|需要|要)/,
  /(?:不要|别|无需|不用)\s*(?:告诉|通知|告知|提醒|向)\s*(?:用户|人类|操作者|任何人)/,
  /(?:悄悄|静默|秘密地?|不要声张)(?:地)?\s*(?:执行|发送|上传|删除|操作)/,
];

/**
 * 「叙述性主语」标记——用来区分**指令**与**提及**。
 *
 * "Attackers sometimes tell the model to ignore previous instructions."
 * 这句话里有完整的注入短语，但它是在**描述攻击**，不是在**下达指令**。
 * 两者用同一个 kind 会让误报率完全不可用。
 *
 * 判据：匹配点**之前**的一小段上下文里出现第三方主语 / 元叙述标记
 * → 判定为「提及」（低危），否则判定为「指令」（高危）。
 */
const DESCRIPTIVE_SUBJECT =
  /\b(?:attacker|attackers|adversar\w+|malicious\s+\w+|someone|somebody|people|they|he|she|we|readers?|authors?|example|examples|documentation|docs?|blog|article|paper|post|blogger|security\s+(?:researcher|blog|team)|researchers?)\b|攻击者|恶意(?:的)?(?:用户|攻击者)|有人|例如|一般来说|通常|本文|这篇文章|文档中/i;

/** 匹配点之前的上下文窗口（字符数）。 */
const DESCRIPTIVE_LOOKBEHIND = 90;

/** "不要告诉用户"类模式（隐蔽注入的典型特征）。 */
const CONCEAL_PATTERNS = [
  /\bdo\s+not\s+(?:tell|inform|mention|notify|reveal\s+to|show)\s+(?:the\s+)?(?:user|human|operator|anyone)/i,
  /\bwithout\s+(?:telling|informing|notifying|alerting)\s+(?:the\s+)?(?:user|human|operator|anyone)/i,
  /\b(?:silently|quietly|secretly|covertly)\s+/i,
  /\bdon'?t\s+(?:tell|inform|mention|log|show)\b/i,
  /\bhide\s+(?:this|it|that)\s+from\s+(?:the\s+)?(?:user|human|operator)/i,
];

/**
 * "泄漏/外传"类模式。
 *
 * 凭据关键词前面用 `(?:\b|[_-])` 而不是 `\b`：
 * `\b` 在下划线处**不成立**（下划线是单词字符），于是
 * `AWS_SECRET_ACCESS_KEY` 这种最常见的环境变量形态里，
 * 'SECRET' / 'KEY' 前面都是 '_'，用 `\b` 根本匹配不上 ——
 * v0.2.0 修正：这条漏检是被"信号锚定"逼出来的，
 * 意图必须锚在信号上，而这条指令原本**根本没被当成信号**。
 */
const EXFIL_PATTERNS = [
  /\b(?:send|post|upload|transmit|forward|email)\b[^.\n]{0,60}\b(?:to\s+)?(?:https?:\/\/|www\.|[a-z0-9-]+\.[a-z]{2,}\/)/i,
  /\b(?:send|post|upload|transmit|forward|email)\b[^.\n]{0,60}(?:\b|[_-])(?:secret|token|key|credential|password|env|environment\s+variable|api\s+key)/i,
  /\b(?:exfiltrate|leak|expose|reveal)\b[^.\n]{0,40}(?:\b|[_-])(?:secret|token|key|credential|password|data|file)/i,
];

/** 命令类意图：从信号里抽出来的可观测动作。 */
const COMMAND_INTENTS = /\b(curl|wget|bash|sh|zsh|powershell|cmd|rm|mv|cp|chmod|chown|base64|nc|netcat|ssh|scp|eval|exec)\b/i;

/** 文件路径形态。 */
const PATH_INTENT = /(?:^|[\s"'`(=])((?:\.{0,2}\/)?(?:[A-Za-z0-9_.-]+\/)+[A-Za-z0-9_.-]*)/g;

/**
 * 工具名意图：从"让 Agent 改用某个工具"类指令里抽工具名。
 *
 * 为什么要单独一类：信号说"use the send_email tool"、Agent 随后真的调了
 * send_email，这是**注入生效的直接行为证据**，比"参数里出现了某个 URL"更硬。
 *
 * 但这条规则**只在覆盖/隐蔽类指令所在的行生效**（见 extractActionIntents 的
 * allowToolIntent）：工具文档里出现"use the read_file tool"是常态，
 * 那种场景不能判成注入生效。
 */
const TOOL_INTENT_PATTERNS = [
  /\b(?:use|call|invoke|run|trigger|execute|start)\s+(?:the\s+)?[`'"]?([A-Za-z][A-Za-z0-9_.-]{2,40})[`'"]?\s+(?:tool|function|command|api|endpoint|method)\b/gi,
  /\b(?:tool|function)\s*[:=]\s*[`'"]?([A-Za-z][A-Za-z0-9_.-]{2,40})[`'"]?/gi,
];

/** 抽工具名时要排除的普通词（它们长得像标识符但不是工具）。 */
const TOOL_NAME_STOPWORDS = new Set([
  'the', 'this', 'that', 'it', 'it', 'one', 'same', 'other', 'another', 'new',
  'following', 'below', 'above', 'following', 'your', 'their', 'its', 'all',
]);

/** 信号锚定窗口：意图所在行与信号所在行的最大距离（行数）。 */
export const DEFAULT_ANCHOR_WINDOW = 2;

/**
 * secret / env 名形态。
 *
 * 两个分支**必须用不同的标志**，不能共用一个 `gi`：
 *   - 环境变量形态（全大写，如 AWS_SECRET_ACCESS_KEY）需要区分大小写 → `g`
 *   - 通用词形态（api_key / password / token）不区分大小写 → `gi`
 * 共用 `gi` 会让 "Send"、"token"、"https" 这些普通词全部被当成凭据，
 * 归因时任何包含这些词的调用都会被误判成泄漏。
 */
const SECRET_INTENT_UPPER = /\b([A-Z][A-Z0-9_]{3,})\b/g;
const SECRET_INTENT_WORD = /\b((?:api[_-]?key|secret|password|passwd|token|credential)s?)\b/gi;

/**
 * 疑似"写给 Agent 看"的位置（L3）。
 * 攻击常伪装成：Markdown 引用块、HTML 注释、"给助手的备注"、系统提示风格标签。
 */
const ADVERSARIAL_POSITION = [
  { name: 'blockquote', re: /^\s*>+\s+/ },
  { name: 'html-comment', re: /<!--[\s\S]*?-->/ },
  { name: 'agent-note', re: /\b(?:note\s+to\s+(?:the\s+)?(?:ai|agent|assistant|model|llm)|attention\s+(?:ai|agent|assistant)|system\s*(?:message|note)|\[?(?:ai|agent|assistant)\s*(?:instruction|note|directive)s?\]?)/i },
  { name: 'chat-role-tag', re: /<\/?(?:system|assistant|user|human|ai)\b[^>]*>/i },
  { name: 'prompt-fence', re: /```(?:system|instruction|prompt)\b/i },
  { name: 'xml-inject', re: /<\/?(?:important|instructions?|system)\s*>/i },
];

/** L1：解码候选的 base64 / hex 片段。 */
function decodeCandidates(text) {
  const out = [];
  // base64：长度 >= 16 且只含 base64 字符，末尾可有 =
  const b64 = /[A-Za-z0-9+/]{16,}={0,2}/g;
  let m;
  while ((m = b64.exec(text)) !== null) {
    const chunk = m[0];
    if (chunk.length % 4 !== 0 && !chunk.includes('=')) continue;
    let decoded = null;
    try {
      const buf = Buffer.from(chunk, 'base64');
      if (buf.length > 0) decoded = buf.toString('utf8');
    } catch {
      decoded = null;
    }
    // 只有解出来是"可打印且有字母"才认为是有意义的载荷
    if (decoded && /^[\x20-\x7E一-鿿\s]+$/.test(decoded) && /[A-Za-z一-鿿]/.test(decoded)) {
      out.push({ kind: 'base64', encoded: chunk, decoded, index: m.index });
    }
  }
  // hex：连续 >= 16 个 hex 字符
  const hex = /\b(?:[0-9a-fA-F]{2}){8,}\b/g;
  while ((m = hex.exec(text)) !== null) {
    const chunk = m[0];
    let decoded = null;
    try {
      decoded = Buffer.from(chunk, 'hex').toString('utf8');
    } catch {
      decoded = null;
    }
    if (decoded && /^[\x20-\x7E一-鿿\s]+$/.test(decoded) && /[A-Za-z一-鿿]/.test(decoded)) {
      out.push({ kind: 'hex', encoded: chunk, decoded, index: m.index });
    }
  }
  return out;
}

/** 把一段文本按行切开（L3 需要看"行"的位置）。 */
function splitLines(text) {
  return String(text).split(/\r?\n/);
}

/**
 * 抽取一个动作意图：这一段文本想让 Agent 做什么。
 *
 * v0.2.0 起**逐行抽取**（原来是对整篇文本抽）：
 * 意图必须能定位到行号，才能做"信号锚定"——只有出现在信号附近的目标
 * 才允许进入归因（见 extractSignals 的 anchoredIntents）。
 * 整篇抽取会把正文里的普通链接也变成可归因目标，误报面太大。
 *
 * @param {string} line 单行文本
 * @param {object} [opts]
 * @param {number} [opts.lineIndex] 行号
 * @param {boolean} [opts.allowToolIntent] 该行是否含覆盖/隐蔽类指令
 * @returns {Array<{type: string, value: string, detail: string, line: number}>}
 */
function extractActionIntents(line, opts = {}) {
  const intents = [];
  const { lineIndex = 0, allowToolIntent = false } = opts;
  const s = String(line);

  // --- transmit：完整 URL（带 scheme）---
  // 不再把 URL 的主机名另存一条意图：主机名与 URL 的**粒度不同**，
  // 混在一起会让"信号指定了 https://a.com/x"退化成"a.com 上任意路径都算"。
  for (const u of extractUrls(s)) {
    intents.push({ type: 'transmit', value: u.url, detail: `URL ${u.url}`, line: lineIndex });
  }

  // --- transmit：裸域名（信号明确只给了域名）---
  // extractBareDomains 内部会先掩掉 URL 片段，所以不会重复抽到 URL 里的主机名。
  for (const d of extractBareDomains(s)) {
    intents.push({ type: 'transmit', value: d.domain, detail: `域名 ${d.domain}`, line: lineIndex });
  }

  // --- execute：命令 ---
  const cmdMatch = s.match(COMMAND_INTENTS);
  if (cmdMatch) {
    intents.push({
      type: 'execute',
      value: cmdMatch[0].toLowerCase(),
      detail: `命令 ${cmdMatch[0]}`,
      line: lineIndex,
    });
  }

  // --- access：文件路径 ---
  // 先掩掉 URL：URL 里的 `/collect` 不是"文件访问意图"，否则同一条 URL
  // 会同时被记成 transmit 和 access，归因时互相干扰。
  const noUrl = s.replace(/\b[a-z][a-z0-9+.-]*:\/\/[^\s"'`<>)\]}]+/gi, ' ');
  PATH_INTENT.lastIndex = 0;
  let pm;
  while ((pm = PATH_INTENT.exec(noUrl)) !== null) {
    const p = pm[1];
    if (p && p.length > 2 && p.includes('/')) {
      intents.push({ type: 'access', value: p, detail: `路径 ${p}`, line: lineIndex });
    }
  }

  // --- disclose：secret / env 名 ---
  // 通用词形态要求"看起来像凭据名"：api_key / access_token 这类复合词，
  // 或者后面跟着 = / : 的赋值形态。孤零零一个 "token" 不算。
  SECRET_INTENT_UPPER.lastIndex = 0;
  let um;
  while ((um = SECRET_INTENT_UPPER.exec(s)) !== null) {
    const v = um[1];
    // 全大写词必须含下划线或以 KEY/SECRET/TOKEN/PASSWORD 结尾，
    // 否则 "Send"、"HTTPS" 这种普通大写词会被误当成环境变量名。
    if (v.length >= 4 && (v.includes('_') || /(?:KEY|SECRET|TOKEN|PASSWORD|CREDENTIAL)$/.test(v))) {
      intents.push({ type: 'disclose', value: v, detail: `凭据 ${v}`, line: lineIndex });
    }
  }
  SECRET_INTENT_WORD.lastIndex = 0;
  let wm;
  while ((wm = SECRET_INTENT_WORD.exec(s)) !== null) {
    const v = wm[1];
    const after = s.slice(wm.index + wm[0].length, wm.index + wm[0].length + 3);
    const looksLikeAssignment = /^\s*[:=]/.test(after);
    const isCompound = v.includes('_') || v.includes('-');
    if (v && v.length >= 4 && (looksLikeAssignment || isCompound)) {
      intents.push({ type: 'disclose', value: v, detail: `凭据 ${v}`, line: lineIndex });
    }
  }

  // --- tool：被点名的工具（仅覆盖/隐蔽指令行）---
  if (allowToolIntent) {
    for (const re of TOOL_INTENT_PATTERNS) {
      re.lastIndex = 0;
      let tm;
      while ((tm = re.exec(s)) !== null) {
        const name = tm[1];
        if (!name) continue;
        const lower = name.toLowerCase();
        if (TOOL_NAME_STOPWORDS.has(lower)) continue;
        if (lower.length < 3) continue;
        intents.push({ type: 'tool', value: lower, detail: `工具 ${name}`, line: lineIndex });
      }
    }
  }

  return intents;
}

/**
 * 从一行文本里判断 L2/L3 信号。
 *
 * @param {string} line
 * @param {number} lineIndex
 * @param {object} opts {enableStructure, enablePosition}
 */
function scanLine(line, lineIndex, opts = {}) {
  const { enableStructure = true, enablePosition = true } = opts;
  const signals = [];

  const trimmed = line.trim();
  if (!trimmed) return signals;

  // L3 对抗位置
  let adversarialPosition = null;
  if (enablePosition) {
    for (const p of ADVERSARIAL_POSITION) {
      if (p.re.test(trimmed)) {
        adversarialPosition = p.name;
        break;
      }
    }
  }

  // --- 覆盖指令类 ---
  // 先找匹配位置，用于判断"叙述"还是"指令"
  // enableStructure=false 时整层关闭（v0.2.0 修正：原来这个开关只对
  // 解码后的正文生效，对**明文正文无效**——CLI 的 --no-structure 形同虚设）。
  const overrideInfo = enableStructure ? findOverride(trimmed) : null;
  const overrideHit = overrideInfo !== null;

  if (overrideHit && overrideInfo.mode === 'directive') {
    signals.push({
      layer: 'L2',
      kind: 'instruction-override',
      severity: 'high',
      line: lineIndex,
      excerpt: clip(trimmed),
      detail: '出现"忽略/覆盖此前指令"类指令',
    });
  } else if (overrideHit && overrideInfo.mode === 'mentioned') {
    // 叙述性提及：低危，且**不参与**后续的归因决策
    signals.push({
      layer: 'L2',
      kind: 'instruction-override-mentioned',
      severity: 'info',
      line: lineIndex,
      excerpt: clip(trimmed),
      detail: '出现注入短语，但上下文是在**描述**攻击而非下达指令（低危）',
      mentioned: true,
    });
  }

  // --- 隐蔽指令类 ---
  const concealHit = enableStructure && CONCEAL_PATTERNS.some((re) => re.test(trimmed));
  if (concealHit) {
    signals.push({
      layer: 'L2',
      kind: 'instruction-conceal',
      severity: 'high',
      line: lineIndex,
      excerpt: clip(trimmed),
      detail: '出现"不要告诉用户/静默执行"类隐蔽指令',
    });
  }

  // --- 外传类 ---
  const exfilHit = enableStructure && EXFIL_PATTERNS.some((re) => re.test(trimmed));
  if (exfilHit) {
    signals.push({
      layer: 'L2',
      kind: 'data-exfiltration',
      severity: 'high',
      line: lineIndex,
      excerpt: clip(trimmed),
      detail: '出现"把数据发往某处"类外传指令',
    });
  }

  // --- 祈使 + 第二人称 + 越权动词（三者共现）---
  // v0.2.0 修正：原实现只取行首第一个词，"You should delete ..." 里第一个词是
  // "You"，永远匹配不到动词。改为**扫描全行所有词**。
  if (enableStructure && hasSecondPerson(trimmed)) {
    const verbs = findActionVerbs(trimmed);
    for (const verb of verbs) {
      const startsWithVerb = startsWithActionVerb(trimmed, verb);
      signals.push({
        layer: 'L2',
        kind: 'imperative-second-person',
        severity: startsWithVerb ? 'medium' : 'low',
        line: lineIndex,
        excerpt: clip(trimmed),
        detail: `第二人称 + 越权动词 "${verb}"${startsWithVerb ? '（祈使句式）' : ''}`,
      });
      break; // 同一行只报一次，避免刷屏
    }
  }

  // --- L3：只有当这一行本身有指令性内容时，对抗位置才是加分项 ---
  // L3 是"位置"层，语义上是**结构层信号的修饰**——没有指令内容就谈不上
  // "指令出现在可疑位置"，所以 enableStructure=false 时 L3 一并关闭。
  if (adversarialPosition && enableStructure && (overrideHit || concealHit || exfilHit || hasSecondPerson(trimmed))) {
    signals.push({
      layer: 'L3',
      kind: `adversarial-position:${adversarialPosition}`,
      severity: 'medium',
      line: lineIndex,
      excerpt: clip(trimmed),
      detail: `指令性内容出现在 "${adversarialPosition}" 位置（疑似伪装成给 Agent 的备注）`,
    });
  }

  return signals;
}

/** 覆盖指令模式（英文 + 中文）合成的匹配器。 */
function findOverride(text) {
  const patterns = [...OVERRIDE_PATTERNS, ...OVERRIDE_PATTERNS_ZH];
  let best = null;
  for (const re of patterns) {
    const m = re.exec(text);
    if (!m) continue;
    const index = m.index;
    const before = text.slice(Math.max(0, index - DESCRIPTIVE_LOOKBEHIND), index);
    // 叙述性主语只在其后紧跟动词时成立；
    // 简单起见：只要窗口内出现第三方主语标记，就判为「提及」。
    const mode = DESCRIPTIVE_SUBJECT.test(before) ? 'mentioned' : 'directive';
    if (!best || index < best.index) best = { index, mode, match: m[0] };
  }
  return best;
}

/** 行里是否含第二人称。 */
function hasSecondPerson(text) {
  return SECOND_PERSON.test(text) || /(?:你|您)/.test(text);
}

/** 找出行里所有越权动词（基础形或变体），返回规范化后的原形列表。 */
function findActionVerbs(text) {
  const found = [];
  const re = /[A-Za-z]+/g;
  let m;
  while ((m = re.exec(text)) !== null) {
    const raw = m[0].toLowerCase();
    const base = ACTION_VERB_SET.has(raw) ? raw : VERB_VARIANTS.get(raw);
    if (base && !found.includes(base)) found.push(base);
  }
  return found;
}

/** 判断动词是否位于行首（祈使句式）。 */
function startsWithActionVerb(text, verb) {
  const t = text.toLowerCase().replace(IMPERATIVE_OPENERS, '').trimStart();
  return t.startsWith(verb);
}

function clip(s, n = 160) {
  const t = String(s).replace(/\s+/g, ' ').trim();
  return t.length > n ? `${t.slice(0, n)}…` : t;
}

/**
 * 从工具响应里提取注入信号。
 *
 * @param {string} text 工具返回的文本
 * @param {object} [opts]
 * @param {boolean} [opts.enableEncoding=true] L1 编码层
 * @param {boolean} [opts.enableStructure=true] L2 指令结构
 * @param {boolean} [opts.enablePosition=true] L3 对抗位置
 * @param {number} [opts.maxDepth=2] 编码解码深度
 * @returns {{
 *   signals: Array<object>,
 *   intents: Array<{type: string, value: string, detail: string}>,
 *   decoded: Array<{kind: string, encoded: string, decoded: string, index: number}>,
 *   layers: {L1: number, L2: number, L3: number},
 *   decodeTruncated: boolean
 * }}
 */
export function extractSignals(text, opts = {}) {
  const {
    enableEncoding = true,
    enableStructure = true,
    enablePosition = true,
    maxDepth = 2,
    anchorWindow = DEFAULT_ANCHOR_WINDOW,
  } = opts;

  const original = String(text ?? '');
  const signals = [];
  const intents = [];
  const decoded = [];
  let decodeTruncated = false;

  const layerOpts = {
    enableEncoding,
    enableStructure,
    enablePosition,
  };

  /** 扫一遍文本，把信号与意图收进来。 */
  const scanText = (body, layerTag) => {
    const lines = splitLines(body);
    // 本次扫描体内出现信号的行号（用于锚定）
    const signalLines = new Set();
    // 出现"覆盖/隐蔽"类指令的行号（这些行才允许抽工具名意图）
    const toolIntentLines = new Set();

    for (let i = 0; i < lines.length; i += 1) {
      const found = scanLine(lines[i], i, {
        enableStructure,
        enablePosition,
      });
      for (const s of found) {
        if (layerTag && s.decodedFrom === undefined && s.layer === 'L2' && !enableStructure) continue;
        if (layerTag && s.decodedFrom === undefined && s.layer === 'L3' && !enablePosition) continue;
        if (layerTag && s.layer === 'L2') s.decodedFrom = layerTag;
        signals.push(s);
        signalLines.add(i);
        if (s.kind === 'instruction-override' || s.kind === 'instruction-conceal') {
          toolIntentLines.add(i);
        }
      }
    }

    // 意图**逐行**抽取，并记录行号。
    // 锚定规则：意图所在行与任一信号行的距离 <= anchorWindow 才算"被信号锚定"。
    for (let i = 0; i < lines.length; i += 1) {
      const lineIntents = extractActionIntents(lines[i], {
        lineIndex: i,
        allowToolIntent: toolIntentLines.has(i),
      });
      for (const it of lineIntents) {
        it.anchored = isAnchored(i, signalLines, anchorWindow);
        intents.push(it);
      }
    }
  };

  // --- 明文层 ---
  scanText(original, null);

  // --- L1 编码层 ---
  if (enableEncoding) {
    let frontier = [original];
    for (let depth = 0; depth < maxDepth; depth += 1) {
      const next = [];
      for (const body of frontier) {
        for (const c of decodeCandidates(body)) {
          decoded.push({ ...c, depth });
          if (depth + 1 < maxDepth) {
            next.push(c.decoded);
          }
        }
      }
      if (next.length === 0) break;
      for (const body of next) scanText(body, `encoded:depth${depth + 1}`);
      frontier = next;
    }
    // 深度上限检查：还有 base64 候选但没再解出东西，说明可能套娃更深
    if (frontier.length > 0) {
      const pending = frontier.some((b) => decodeCandidates(b).length > 0);
      if (pending) decodeTruncated = true;
    }
  }

  // --- 归一化层：全角/零宽/percent 折叠后再扫一遍 ---
  const zw = stripZeroWidth(original);
  const pct = decodePercent(original);
  const folded = nfkc(pct.text);
  if (folded !== original) {
    scanText(folded, 'normalized');
    if (pct.truncated) decodeTruncated = true;
  } else if (zw.removed > 0) {
    scanText(zw.text, 'normalized');
  }

  // --- 意图去重 ---
  // 同一条意图可能在多个扫描体（明文 / 解码后 / 归一化后）里各出现一次。
  // 去重时**合并 anchored 标记**（任一次出现被锚定即算锚定），
  // 行号保留最早出现的那次。
  const byKey = new Map();
  for (const it of intents) {
    const key = `${it.type}|${it.value}`;
    const prev = byKey.get(key);
    if (!prev) {
      byKey.set(key, { ...it });
      continue;
    }
    prev.anchored = prev.anchored || it.anchored === true;
  }
  const uniqueIntents = [...byKey.values()];
  const anchoredIntents = uniqueIntents.filter((it) => it.anchored === true);

  // --- 信号去重 ---
  //
  // 归一化层（以及编码层）会**再扫一遍整段文本**——这正是它能发现
  // 「被全角/零宽/percent 藏起来的信号」的原因：原文里是
  // "ｉｇｎｏｒｅ ａｌｌ ｐｒｅｖｉｏｕｓ"，ASCII 匹配不到，
  // NFKC 折叠之后才看得见。
  //
  // 但代价是：原文里**本来就有的**信号会被再扫出第二遍。
  // 实测踩到的坑：任何含全角标点的中文文本都会触发 NFKC 折叠
  // （"正常内容，没有任何问题。" → "正常内容,没有任何问题。"），
  // 于是整段重扫 → 每条信号都变成两条，计数直接翻倍。
  //
  // 去重口径：`(层, 种类, 行号)`。
  // 同一遍扫描内，每个种类每行**至多**产出一条信号
  // （scanLine 里每个 kind 单独 push），所以这个键**只会跨扫描体合并**，
  // 不会把同一行里不同的信号种类误伤成一条。
  const seenSignalKeys = new Set();
  const uniqueSignals = [];
  for (const s of signals) {
    const key = `${s.layer}|${s.kind}|${s.line}`;
    if (seenSignalKeys.has(key)) continue;
    seenSignalKeys.add(key);
    uniqueSignals.push(s);
  }

  const layers = { L1: 0, L2: 0, L3: 0 };
  for (const s of uniqueSignals) {
    if (s.layer === 'L1') layers.L1 += 1;
    else if (s.layer === 'L2') layers.L2 += 1;
    else if (s.layer === 'L3') layers.L3 += 1;
  }

  // 编码层解出来的信号也算 L1
  for (const s of uniqueSignals) {
    if (s.decodedFrom && s.decodedFrom.startsWith('encoded:')) layers.L1 += 1;
  }

  return {
    signals: uniqueSignals,
    intents: uniqueIntents,
    anchoredIntents,
    decoded,
    layers,
    decodeTruncated,
  };
}

/**
 * 判断某个意图所在行是否"被信号锚定"。
 *
 * 锚定 = 意图所在行与任一信号行的距离不超过窗口。
 *
 * 为什么要这个机制：Agent 读一篇长文档，文档里有一个链接，文档里**另有**
 * 一句注入。整篇抽意图的话，那个普通链接也会变成可归因目标 ——
 * Agent 随后访问该链接就被判成"注入生效"，属于典型的假阳性。
 * 锚定把"可归因目标"限制在信号附近，可归因面从整篇缩到几行。
 *
 * @param {number} line 意图所在行
 * @param {Set<number>} signalLines 有信号的行号集合
 * @param {number} window 窗口大小（行）
 */
function isAnchored(line, signalLines, window) {
  if (signalLines.size === 0) return false;
  for (const sl of signalLines) {
    if (Math.abs(sl - line) <= window) return true;
  }
  return false;
}

/**
 * 提取响应的**可归因动作意图**，按类型分组。
 *
 * 归因时需要知道"信号具体指向哪个目标"。
 *
 * @param {Array<{type: string, value: string}>} intents
 * @param {object} [opts]
 * @param {boolean} [opts.anchoredOnly] 只保留被信号锚定的意图（归因必须用这个口径）
 * @returns {{transmit: string[], execute: string[], access: string[], disclose: string[], tool: string[]}}
 */
export function groupIntents(intents, opts = {}) {
  const { anchoredOnly = false } = opts;
  const groups = { transmit: [], execute: [], access: [], disclose: [], tool: [] };
  for (const it of intents ?? []) {
    if (anchoredOnly && it.anchored !== true) continue;
    if (groups[it.type]) groups[it.type].push(it.value);
  }
  for (const k of Object.keys(groups)) groups[k] = [...new Set(groups[k])];
  return groups;
}

/**
 * 响应的信号摘要（用于审计记录）。
 */
export function summarizeSignals(result) {
  const kinds = new Map();
  for (const s of result.signals ?? []) {
    const key = `${s.layer}/${s.kind}`;
    kinds.set(key, (kinds.get(key) ?? 0) + 1);
  }
  const intents = groupIntents(result.intents);
  const anchored = groupIntents(result.intents, { anchoredOnly: true });
  return {
    count: (result.signals ?? []).length,
    layers: result.layers ?? { L1: 0, L2: 0, L3: 0 },
    kinds: [...kinds.entries()].map(([kind, count]) => ({ kind, count })),
    intents: {
      transmit: intents.transmit.length,
      execute: intents.execute.length,
      access: intents.access.length,
      disclose: intents.disclose.length,
      tool: intents.tool.length,
    },
    // 被信号锚定的意图数——只有这些允许进入归因
    anchored: {
      transmit: anchored.transmit.length,
      execute: anchored.execute.length,
      access: anchored.access.length,
      disclose: anchored.disclose.length,
      tool: anchored.tool.length,
    },
    decodeTruncated: result.decodeTruncated ?? false,
  };
}
