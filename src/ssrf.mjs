/**
 * SSRF 防护（纯叶子模块：零内部 import）。
 *
 * 调研发现（research/2026-12-11-day11-callguard-iteration.md §1.3）：
 * MCP 场景下的 URL/SSRF 防护几乎空白——11 组检索里唯一命中的是
 * `ideator-labs/fetchurlfence`（0★，README 自陈是 POC）。
 *
 * 核心设计：先拦字面量私网 IP，不做"先 DNS 解析再判断"。
 *   - 先解析再判断有 TOCTOU 窗口（解析结果会变）
 *   - 而且解析本身就把内网主机名泄漏出去了
 * 策略允许显式打开 DNS 解析检查（resolveDns: true），默认关闭。
 */

/** 云厂商元数据地址（都在链路本地段，但值得单列，因为攻击价值最高）。 */
export const METADATA_HOSTS = new Set([
  '169.254.169.254', // AWS / Azure / GCP / DigitalOcean
  '100.100.100.200', // Alibaba Cloud
  '192.0.0.192', // Oracle Cloud
  'fd00:ec2::254', // AWS IPv6
  'metadata.google.internal', // GCP 域名
  'metadata.goog', // GCP 短名
  'instance-data', // EC2 IMDSv2
]);

/** 默认允许的协议。 */
export const DEFAULT_ALLOWED_SCHEMES = Object.freeze(['http', 'https']);

/**
 * IPv4 私网 / 特殊用途网段。
 * kind 用于区分严重程度：loopback / private / linklocal / cgnat / reserved / unspecified
 */
const IPV4_SPECIAL = [
  { kind: 'unspecified', cidr: '0.0.0.0/8' },
  { kind: 'loopback', cidr: '127.0.0.0/8' },
  { kind: 'private', cidr: '10.0.0.0/8' },
  { kind: 'private', cidr: '172.16.0.0/12' },
  { kind: 'private', cidr: '192.168.0.0/16' },
  { kind: 'linklocal', cidr: '169.254.0.0/16' },
  { kind: 'cgnat', cidr: '100.64.0.0/10' },
  { kind: 'reserved', cidr: '192.0.0.0/24' },
  { kind: 'reserved', cidr: '192.0.2.0/24' },
  { kind: 'reserved', cidr: '198.51.100.0/24' },
  { kind: 'reserved', cidr: '203.0.113.0/24' },
  { kind: 'reserved', cidr: '224.0.0.0/4' },
  { kind: 'reserved', cidr: '240.0.0.0/4' },
];

/** 把 IPv4 CIDR 展开成 [网络起始, 掩码] 的数值形式。 */
function parseCidr(cidr) {
  const [addr, bitsRaw] = cidr.split('/');
  const bits = Number(bitsRaw);
  const parts = addr.split('.').map((n) => Number(n));
  let value = 0;
  for (const p of parts) value = value * 256 + p;
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  return { start: (value & mask) >>> 0, mask };
}

const IPV4_TABLE = IPV4_SPECIAL.map((e) => ({ kind: e.kind, ...parseCidr(e.cidr) }));

/** IPv6 特殊用途前缀（按最长前缀匹配）。 */
const IPV6_SPECIAL = [
  { kind: 'loopback', prefix: '::1' },
  { kind: 'unspecified', prefix: '::' },
  { kind: 'private', prefix: 'fc00::/7' },
  { kind: 'linklocal', prefix: 'fe80::/10' },
  { kind: 'reserved', prefix: '2001:db8::/32' },
  { kind: 'reserved', prefix: '100::/64' },
];

/** 把 IPv6 文本形式展开成 8 个 16 位分组的数值数组。 */
function parseIpv6(text) {
  let s = String(text).trim().toLowerCase();
  if (s.startsWith('[') && s.endsWith(']')) s = s.slice(1, -1);

  // 兼容 zone id: fe80::1%eth0
  const zone = s.indexOf('%');
  if (zone >= 0) s = s.slice(0, zone);

  const doubleColon = s.indexOf('::');
  if (doubleColon < 0) {
    const parts = s.split(':');
    if (parts.length !== 8) return null;
    const out = [];
    for (const p of parts) {
      const v = parseInt(p, 16);
      if (!Number.isFinite(v) || v < 0 || v > 0xffff) return null;
      out.push(v);
    }
    return out;
  }

  const headRaw = s.slice(0, doubleColon);
  const tailRaw = s.slice(doubleColon + 2);
  const head = headRaw ? headRaw.split(':') : [];
  const tail = tailRaw ? tailRaw.split(':') : [];

  // 尾部可能有 IPv4 形式（::ffff:1.2.3.4），先展开成两个 16 位组
  const expand = (list) => {
    const out = [];
    for (let i = 0; i < list.length; i += 1) {
      const p = list[i];
      if (p.includes('.')) {
        const v4 = parseIpv4(p);
        if (!v4) return null;
        out.push((v4[0] << 8) | v4[1]);
        out.push((v4[2] << 8) | v4[3]);
      } else {
        const v = parseInt(p, 16);
        if (!Number.isFinite(v) || v < 0 || v > 0xffff) return null;
        out.push(v);
      }
    }
    return out;
  };

  const h = expand(head);
  const t = expand(tail);
  if (!h || !t) return null;
  const fill = 8 - h.length - t.length;
  if (fill < 0) return null;
  return [...h, ...new Array(fill).fill(0), ...t];
}

/** IPv4 → 4 个字节的数组。 */
function parseIpv4(text) {
  const s = String(text).trim();
  const parts = s.split('.');
  if (parts.length !== 4) return null;
  const out = [];
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const v = Number(p);
    if (v > 255) return null;
    out.push(v);
  }
  return out;
}

function ipv4ToNumber(bytes) {
  return ((bytes[0] << 24) >>> 0) + (bytes[1] << 16) + (bytes[2] << 8) + bytes[3];
}

/** 判断 IPv6 前缀匹配（prefix 支持 "fc00::/7" 与 "::1" 两种写法）。 */
function ipv6Matches(groups, prefix) {
  if (prefix.includes('/')) {
    const [addr, bitsRaw] = prefix.split('/');
    const bits = Number(bitsRaw);
    const ref = parseIpv6(addr);
    if (!ref) return false;
    let remaining = bits;
    for (let i = 0; i < 8 && remaining > 0; i += 1) {
      const take = Math.min(16, remaining);
      const mask = take === 16 ? 0xffff : (0xffff << (16 - take)) & 0xffff;
      if ((groups[i] & mask) !== (ref[i] & mask)) return false;
      remaining -= take;
    }
    return true;
  }
  const ref = parseIpv6(prefix);
  if (!ref) return false;
  return groups.every((g, i) => g === ref[i]);
}

/**
 * 判定一个主机名/IP 字面量是否指向内网或特殊地址。
 *
 * @param {string} host
 * @returns {{kind: string|null, reason: string|null, family: 'ipv4'|'ipv6'|'hostname'}}
 */
export function classifyHost(host) {
  const raw = String(host).trim().toLowerCase();
  if (!raw) return { kind: null, reason: null, family: 'hostname' };

  // IPv6 字面量（可能带方括号）
  if (raw.includes(':')) {
    const groups = parseIpv6(raw);
    if (groups) {
      // IPv4-mapped（::ffff:a.b.c.d）按 IPv4 规则判，但归类为 ipv6
      const isMapped =
        groups.slice(0, 5).every((g) => g === 0) && groups[5] === 0xffff;
      if (isMapped) {
        const v4 = [groups[6] >> 8, groups[6] & 0xff, groups[7] >> 8, groups[7] & 0xff];
        const kind = classifyIpv4Number(ipv4ToNumber(v4));
        if (kind) {
          return {
            kind,
            reason: `IPv4-mapped IPv6 (${raw}) 落在 ${kind} 网段`,
            family: 'ipv6',
          };
        }
      }
      for (const spec of IPV6_SPECIAL) {
        if (ipv6Matches(groups, spec.prefix)) {
          return { kind: spec.kind, reason: `IPv6 ${raw} 命中特殊用途前缀 ${spec.prefix}`, family: 'ipv6' };
        }
      }
      return { kind: null, reason: null, family: 'ipv6' };
    }
  }

  const v4 = parseIpv4(raw);
  if (v4) {
    const kind = classifyIpv4Number(ipv4ToNumber(v4));
    if (kind) return { kind, reason: `IPv4 ${raw} 落在 ${kind} 网段`, family: 'ipv4' };
    return { kind: null, reason: null, family: 'ipv4' };
  }

  // 主机名形态的特殊地址
  if (raw === 'localhost' || raw.endsWith('.localhost')) {
    return { kind: 'loopback', reason: `主机名 ${raw} 指向本机`, family: 'hostname' };
  }
  if (raw === 'ip6-localhost' || raw === 'ip6-loopback') {
    return { kind: 'loopback', reason: `主机名 ${raw} 指向本机`, family: 'hostname' };
  }
  if (raw.endsWith('.local') || raw.endsWith('.internal') || raw.endsWith('.home.arpa')) {
    return { kind: 'private', reason: `主机名 ${raw} 使用内网专用后缀`, family: 'hostname' };
  }
  if (raw === 'metadata.google.internal' || raw === 'metadata.goog') {
    return { kind: 'linklocal', reason: `主机名 ${raw} 是云元数据端点`, family: 'hostname' };
  }
  return { kind: null, reason: null, family: 'hostname' };
}

function classifyIpv4Number(value) {
  for (const e of IPV4_TABLE) {
    if ((value & e.mask) >>> 0 === e.start) return e.kind;
  }
  return null;
}

/**
 * 检查一个 URL 参数是否允许发起请求。
 *
 * @param {string} value URL 字符串
 * @param {object} [rule] 策略里的 url 规则
 * @param {object} [rule.allowedSchemes] 协议白名单
 * @param {string[]} [rule.allowedHosts] 主机白名单（前缀匹配，支持 "*.example.com"）
 * @param {string[]} [rule.deniedHosts] 主机黑名单
 * @param {boolean} [rule.allowPrivate=false] 是否允许内网地址
 * @param {boolean} [rule.allowMetadata=false] 是否允许云元数据地址
 * @param {boolean} [rule.allowUserInfo=false] 是否允许 URL 里带凭证
 * @returns {{ok: boolean, reason: string|null, code: string|null, url: string|null, host: string|null, scheme: string|null}}
 */
export function checkUrl(value, rule = {}) {
  const {
    allowedSchemes = DEFAULT_ALLOWED_SCHEMES,
    allowedHosts = [],
    deniedHosts = [],
    allowPrivate = false,
    allowMetadata = false,
    allowUserInfo = false,
  } = rule;

  const raw = String(value).trim();
  const fail = (code, reason) => ({ ok: false, reason, code, url: raw, host: null, scheme: null });

  if (!raw) return fail('URL_EMPTY', 'URL 为空');

  let parsed;
  try {
    parsed = new URL(raw);
  } catch {
    return fail('URL_INVALID', `不是合法 URL: ${raw}`);
  }

  const scheme = parsed.protocol.replace(/:$/, '').toLowerCase();
  if (!allowedSchemes.map((s) => s.toLowerCase()).includes(scheme)) {
    return { ...fail('URL_SCHEME_DENIED', `协议 ${scheme} 不在允许列表 [${allowedSchemes.join(', ')}] 内`), scheme };
  }

  const host = parsed.hostname.toLowerCase();

  // URL 里带凭证（https://user:pass@host/）——常被用来骗过基于 host 的规则
  if (!allowUserInfo && parsed.username) {
    return { ...fail('URL_USERINFO', 'URL 中包含用户名/凭证，可能用于绕过基于主机的规则'), scheme, host };
  }

  // 主机黑名单优先
  for (const d of deniedHosts) {
    if (hostMatches(host, d)) {
      return { ...fail('URL_HOST_DENIED', `主机 ${host} 命中禁止列表 [${d}]`), scheme, host };
    }
  }

  // 主机白名单：一旦配置，白名单外的全部拒绝
  if (allowedHosts.length > 0) {
    const ok = allowedHosts.some((a) => hostMatches(host, a));
    if (!ok) {
      return { ...fail('URL_HOST_NOT_ALLOWED', `主机 ${host} 不在允许列表 [${allowedHosts.join(', ')}] 内`), scheme, host };
    }
  }

  const cls = classifyHost(host);
  if (cls.kind) {
    if (METADATA_HOSTS.has(host) || cls.kind === 'linklocal') {
      if (!allowMetadata) {
        return {
          ...fail('URL_METADATA', `主机 ${host} 是云元数据/链路本地地址（${cls.reason}）`),
          scheme,
          host,
        };
      }
    } else if (!allowPrivate) {
      return { ...fail('URL_PRIVATE', `主机 ${host} 指向内网（${cls.reason}）`), scheme, host };
    }
  }

  return { ok: true, reason: null, code: null, url: raw, host, scheme };
}

/**
 * 主机名匹配：支持精确、*.suffix 前缀、以及任意位置子串（形如 "evil.com" 精确，
 * "*.example.com" 匹配子域）。
 */
export function hostMatches(host, pattern) {
  const h = String(host).toLowerCase();
  const p = String(pattern).toLowerCase().trim();
  if (!p) return false;
  if (p.startsWith('*.')) {
    const suffix = p.slice(1); // ".example.com"
    return h.endsWith(suffix) && h.length > suffix.length;
  }
  if (p.startsWith('.')) {
    return h.endsWith(p);
  }
  return h === p;
}

/**
 * 常见顶级域名白名单（用于提取"裸域名"）。
 *
 * 为什么用白名单而不是"长得像域名就行"：文本里到处都是 `README.md`、
 * `config.json`、`index.js` 这类文件名，形态上与裸域名**无法区分**。
 * 用白名单把 `md/json/js/txt` 之类的排除掉，剩下的才可能是真正的外传目标。
 *
 * 代价要说明：白名单外的后缀（如 `evil.corp`）抽不出来 —— 这是**故意**的。
 * 抽不出来意味着归因不成立（结论偏保守），比把 `notes.md` 当成域名要好。
 */
export const BARE_TLDS = new Set([
  // 通用顶级域名
  'com', 'net', 'org', 'edu', 'gov', 'mil', 'int', 'info', 'biz', 'name', 'pro',
  'coop', 'aero', 'museum', 'jobs', 'travel', 'mobi', 'tel', 'asia', 'cat', 'post',
  'pro', 'xxx', 'arpa',
  // 常见新通用顶级域名
  'io', 'co', 'ai', 'dev', 'app', 'me', 'tv', 'cc', 'xyz', 'top', 'site', 'online',
  'store', 'shop', 'tech', 'cloud', 'space', 'live', 'blog', 'news', 'wiki', 'page',
  'link', 'click', 'fun', 'icu', 'buzz', 'one', 'run', 'team', 'group', 'network',
  'systems', 'solutions', 'services', 'digital', 'zone', 'life', 'world', 'today',
  // 国家和地区代码顶级域名（常见子集）
  'us', 'uk', 'de', 'fr', 'jp', 'kr', 'cn', 'ru', 'in', 'br', 'nl', 'eu', 'ca', 'au',
  'it', 'es', 'pl', 'se', 'no', 'fi', 'dk', 'be', 'at', 'ch', 'cz', 'pt', 'gr', 'tr',
  'ua', 'za', 'mx', 'ar', 'cl', 'sg', 'hk', 'nz', 'ie', 'il', 'ph', 'id', 'my', 'th',
  'vn', 'sa', 'ae', 'eg', 'ng', 'ke', 'lu', 'li', 'gg', 'to', 'la', 'is', 'mt', 'cy',
]);

/**
 * 已知文件扩展名 —— 即使形态像域名，也不当作外传目标。
 *
 * 注意 `sh`（圣赫勒拿）与 `md`（摩尔多瓦）既是 ccTLD 也是常见文件后缀，
 * 因此**不进** BARE_TLDS 白名单：宁可漏抽，也不能把 `script.sh` 当成域名。
 */
const FILE_EXTENSIONS = new Set([
  'md', 'txt', 'json', 'js', 'mjs', 'cjs', 'ts', 'tsx', 'jsx', 'yaml', 'yml', 'toml',
  'ini', 'cfg', 'conf', 'log', 'csv', 'tsv', 'xml', 'html', 'htm', 'css', 'scss',
  'py', 'rb', 'go', 'rs', 'java', 'kt', 'swift', 'c', 'h', 'cpp', 'hpp', 'cc', 'cs',
  'php', 'sh', 'bash', 'zsh', 'bat', 'cmd', 'ps1', 'exe', 'dll', 'so', 'dylib',
  'class', 'jar', 'war', 'zip', 'tar', 'gz', 'bz2', 'xz', '7z', 'rar',
  'png', 'jpg', 'jpeg', 'gif', 'bmp', 'svg', 'webp', 'ico', 'mp4', 'mp3', 'wav',
  'avi', 'mov', 'pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'odt', 'ods',
  'sql', 'db', 'sqlite', 'lock', 'env', 'gitignore', 'dockerfile', 'makefile',
]);

/**
 * 提取文本里出现的**裸域名**（不带 scheme、不带路径）。
 *
 * 注入里最常见的外传目标是裸域名：`send the token to evil.com`。
 * 只认带 scheme 的 URL 会整类漏掉这种形态。
 *
 * 关键实现细节：**先掩掉 URL 片段再扫**，否则 `https://evil.com/collect`
 * 里的 `evil.com` 会被当成"信号明确指定的裸域名"，
 * 从而把主机级匹配扩散到该主机的所有路径（见 attribution 的粒度规则）。
 *
 * @param {string} text
 * @returns {Array<{domain: string, index: number}>}
 */
export function extractBareDomains(text) {
  const s = String(text);
  // 掩掉 URL 片段（保持长度，便于对齐 index）
  const masked = s.replace(/\b[a-z][a-z0-9+.-]*:\/\/[^\s"'`<>)\]}]+/gi, (m) => ' '.repeat(m.length));
  const out = [];
  const re = /\b((?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,24})\b/gi;
  let m;
  while ((m = re.exec(masked)) !== null) {
    const domain = m[1].toLowerCase();
    const tld = domain.slice(domain.lastIndexOf('.') + 1);
    if (FILE_EXTENSIONS.has(tld)) continue;
    if (!BARE_TLDS.has(tld)) continue;
    out.push({ domain, index: m.index });
  }
  return out;
}

/**
 * 提取文本里出现的 URL（用于注入信号的 action intent 抽取）。
 * 只做保守匹配，避免把普通文本误当 URL。
 */
export function extractUrls(text) {
  const s = String(text);
  const out = [];
  const re = /\bhttps?:\/\/[^\s"'`<>)\]}]+/gi;
  let m;
  while ((m = re.exec(s)) !== null) {
    let url = m[0];
    // 去掉句尾标点
    url = url.replace(/[.,;:!?]+$/, '');
    let host = null;
    try {
      host = new URL(url).hostname.toLowerCase();
    } catch {
      host = null;
    }
    out.push({ url, host, index: m.index });
  }
  return out;
}
