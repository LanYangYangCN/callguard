/**
 * 日志：全部写 stderr，且绝不写 stdout（stdout 是 MCP 协议通道）。
 */

const LEVELS = { silent: 0, error: 1, warn: 2, info: 3, debug: 4 };

export function createLogger({ level = 'info', stream = process.stderr, json = false } = {}) {
  const threshold = LEVELS[level] ?? LEVELS.info;

  const emit = (lvl, msg, extra) => {
    if ((LEVELS[lvl] ?? 99) > threshold) return;
    const payload = { ts: new Date().toISOString(), level: lvl, msg, ...(extra ?? {}) };
    try {
      stream.write(json ? `${JSON.stringify(payload)}\n` : `[callguard:${lvl}] ${msg}${extra ? ` ${JSON.stringify(extra)}` : ''}\n`);
    } catch {
      /* ignore */
    }
  };

  return {
    level,
    error: (m, e) => emit('error', m, e),
    warn: (m, e) => emit('warn', m, e),
    info: (m, e) => emit('info', m, e),
    debug: (m, e) => emit('debug', m, e),
  };
}
