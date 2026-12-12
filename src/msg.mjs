/**
 * JSON-RPC / MCP 消息基础工具。
 *
 * MCP 的 stdio 传输是一行一条 JSON-RPC 消息（不是 LSP 的 Content-Length 分帧），
 * 所以这里只需要做行级解析即可。
 */

/** CallGuard 自主定义的错误码（保留区间 -32000 ~ -32099）。 */
export const ERR_DENIED = -32001;
export const ERR_BUDGET = -32002;
export const ERR_POLICY = -32003;

export function isObject(m) {
  return m !== null && typeof m === 'object' && !Array.isArray(m);
}

/** 请求：有 method 且有 id。 */
export function isRequest(m) {
  return isObject(m) && typeof m.method === 'string' && 'id' in m && m.id !== null;
}

/** 通知：有 method 但没有 id。 */
export function isNotification(m) {
  return isObject(m) && typeof m.method === 'string' && !('id' in m);
}

/** 响应：有 id 且有 result 或 error。 */
export function isResponse(m) {
  return isObject(m) && 'id' in m && m.id !== null && ('result' in m || 'error' in m);
}

export function isResponseTo(m, id) {
  return isResponse(m) && m.id === id;
}

/** 解析一行；不是合法 JSON 返回 null（调用方决定是丢弃还是透传）。 */
export function parseLine(line) {
  const t = String(line).trim();
  if (!t) return null;
  try {
    const v = JSON.parse(t);
    return isObject(v) ? v : null;
  } catch {
    return null;
  }
}

export function jsonRpcError(id, code, message, data) {
  const err = { code, message };
  if (data !== undefined) err.data = data;
  return { jsonrpc: '2.0', id: id === undefined ? null : id, error: err };
}

export function jsonRpcResult(id, result) {
  return { jsonrpc: '2.0', id: id === undefined ? null : id, result };
}

/** MCP 工具调用被拒时，返回给 Agent 的标准错误负载（同时也是 JSON-RPC error）。 */
export function denialError(id, { tool, reason, rule, violations }) {
  return jsonRpcError(id, ERR_DENIED, `CallGuard 拒绝了工具调用 ${tool}: ${reason}`, {
    gateway: 'callguard',
    tool,
    reason,
    rule: rule ?? null,
    violations: violations ?? [],
  });
}

export function budgetError(id, { tool, reason }) {
  return jsonRpcError(id, ERR_BUDGET, `CallGuard 预算超限: ${reason}`, {
    gateway: 'callguard',
    tool,
    reason,
  });
}

/** 从 MCP 工具结果里抽出可读文本（用于脱敏/截断与审计摘要）。 */
export function extractText(result) {
  if (!isObject(result)) return '';
  const parts = [];
  if (Array.isArray(result.content)) {
    for (const item of result.content) {
      if (isObject(item) && typeof item.text === 'string') parts.push(item.text);
    }
  }
  if (isObject(result.structuredContent)) {
    try {
      parts.push(JSON.stringify(result.structuredContent));
    } catch {
      /* 忽略不可序列化的结构化内容 */
    }
  }
  return parts.join('\n');
}

/** 把工具结果重建成"只有一段文本"的精简结果（截断时用）。 */
export function textResult(text, isError = false) {
  return { content: [{ type: 'text', text }], isError };
}
