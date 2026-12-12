/**
 * 会话预算：限制 Agent 在一次会话里能花掉的调用次数与字节数。
 *
 * 超限时返回明确错误而不是静默截断——"省 token"必须可观测，
 * 否则 Agent 会在预算耗尽后拿到一堆看不懂的截断结果。
 */

export class Budget {
  constructor(config = {}) {
    this.limits = {
      maxCalls: num(config.maxCalls),
      maxArgsBytes: num(config.maxArgsBytes),
      maxResultBytes: num(config.maxResultBytes),
      maxTotalResultBytes: num(config.maxTotalResultBytes),
    };
    this.used = { calls: 0, resultBytes: 0, argsBytes: 0 };
  }

  /** 调用前检查（不计数）。 */
  check(tool, argsBytes = 0) {
    const { maxCalls, maxArgsBytes, maxTotalResultBytes } = this.limits;
    if (maxCalls !== null && this.used.calls >= maxCalls) {
      return { ok: false, reason: `会话工具调用次数已达上限 ${maxCalls}` };
    }
    if (maxArgsBytes !== null && argsBytes > maxArgsBytes) {
      return { ok: false, reason: `单次请求参数 ${argsBytes} 字节超过上限 ${maxArgsBytes}` };
    }
    if (maxTotalResultBytes !== null && this.used.resultBytes >= maxTotalResultBytes) {
      return { ok: false, reason: `会话返回总量已达上限 ${maxTotalResultBytes} 字节` };
    }
    return { ok: true };
  }

  /** 调用计数。 */
  countCall() {
    this.used.calls += 1;
  }

  /** 结果字节计数，返回是否超出单次上限（超出则需要截断）。 */
  accountResult(bytes) {
    this.used.resultBytes += bytes;
    const over = this.limits.maxResultBytes !== null && bytes > this.limits.maxResultBytes;
    return { over, limit: this.limits.maxResultBytes, bytes };
  }

  snapshot() {
    return {
      limits: { ...this.limits },
      used: { ...this.used },
    };
  }
}

function num(v) {
  return typeof v === 'number' && Number.isFinite(v) ? v : null;
}
