/**
 * 审计日志：JSONL，一行一条决策记录。
 *
 * 设计目标是"事后可复核"：
 *   - 每条记录包含足够信息重放决策（工具名、脱敏后的参数、命中的规则）
 *   - `callguard check` 可以用新策略重放旧审计，发现策略漂移
 */

import fs from 'node:fs';
import path from 'node:path';

export class AuditLog {
  constructor({ path: file, enabled = true, includeArgs = true, includeResultPreview = false, maxPreviewBytes = 200 } = {}) {
    this.file = file ? path.resolve(file) : null;
    this.enabled = enabled && Boolean(this.file);
    this.includeArgs = includeArgs;
    this.includeResultPreview = includeResultPreview;
    this.maxPreviewBytes = maxPreviewBytes;
    this.seq = 0;
    if (this.enabled) {
      fs.mkdirSync(path.dirname(this.file), { recursive: true });
    }
  }

  record(entry) {
    if (!this.enabled) return null;
    this.seq += 1;
    const row = { seq: this.seq, ts: new Date().toISOString(), ...entry };
    try {
      fs.appendFileSync(this.file, `${JSON.stringify(row)}\n`);
    } catch {
      /* 审计写失败不应打断会话 */
    }
    return row;
  }
}

export function readAudit(file) {
  const abs = path.resolve(file);
  const text = fs.readFileSync(abs, 'utf8');
  const rows = [];
  for (const line of text.split('\n')) {
    const t = line.trim();
    if (!t) continue;
    try {
      rows.push(JSON.parse(t));
    } catch {
      /* 跳过损坏行 */
    }
  }
  return rows;
}

export function summarizeAudit(rows) {
  const byTool = {};
  const summary = {
    total: rows.length,
    allowed: 0,
    denied: 0,
    asked: 0,
    budgetExceeded: 0,
    errors: 0,
    redactions: 0,
    bytesOut: 0,
    byTool,
  };
  for (const r of rows) {
    const t = r.tool ?? 'unknown';
    byTool[t] = byTool[t] ?? { total: 0, allowed: 0, denied: 0, asked: 0 };
    byTool[t].total += 1;
    const decision = r.decision ?? 'unknown';
    if (decision === 'allow') {
      summary.allowed += 1;
      byTool[t].allowed += 1;
    } else if (decision === 'deny') {
      summary.denied += 1;
      byTool[t].denied += 1;
    } else if (decision === 'ask') {
      summary.asked += 1;
      byTool[t].asked += 1;
    } else if (decision === 'budget_exceeded') {
      summary.budgetExceeded += 1;
    } else if (decision === 'error') {
      summary.errors += 1;
    }
    summary.redactions += r.redactions?.count ?? 0;
    summary.bytesOut += r.resultBytes ?? 0;
  }
  return summary;
}
