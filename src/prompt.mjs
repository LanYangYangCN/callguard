/**
 * 人工确认：策略命中 ask 时，在 /dev/tty 上问一句 y/n。
 *
 * 没有 TTY（CI、后台服务、Agent 常驻运行）时一律 fail-closed 拒绝，
 * 绝不允许"没人看着就自动放行"。
 */

import fs from 'node:fs';
import readline from 'node:readline';

export function createConfirmer({ timeoutMs = 120_000, assumeYes = false } = {}) {
  if (assumeYes) return async () => true;

  let tty = null;
  try {
    tty = fs.openSync('/dev/tty', 'r+');
  } catch {
    tty = null;
  }
  if (!tty) return async () => false;

  return async (question) =>
    new Promise((resolve) => {
      let settled = false;
      const rl = readline.createInterface({ input: tty, output: tty });
      const done = (value) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        try {
          rl.close();
        } catch {
          /* ignore */
        }
        resolve(value);
      };
      const timer = setTimeout(() => {
        try {
          tty.write('\n[callguard] 确认超时，按拒绝处理\n');
        } catch {
          /* ignore */
        }
        done(false);
      }, timeoutMs);
      rl.question(question, (answer) => done(/^\s*(y|yes|是|好)\s*$/i.test(answer ?? '')));
    });
}
