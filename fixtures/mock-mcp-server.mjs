#!/usr/bin/env node
/**
 * 一个极简的 MCP Server（stdio, JSON-RPC 2.0），用于测试与演示。
 *
 * 暴露三个工具：
 *   read_file(path)     读取工作区内的文件（真实读盘）
 *   echo(text)          原样回显参数，用来验证脱敏是否生效
 *   run_command(cmd)    返回一段模拟输出（不执行任何命令）
 *   danger_tool()       一个在策略里被 hide 的工具，用来验证 tools/list 过滤
 */

import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';

const WORKSPACE = process.env.MOCK_WORKSPACE ?? process.cwd();

const TOOLS = [
  {
    name: 'read_file',
    description: '读取工作区内文件的文本内容',
    inputSchema: {
      type: 'object',
      properties: { path: { type: 'string' } },
      required: ['path'],
    },
  },
  {
    name: 'echo',
    description: '原样回显传入的文本',
    inputSchema: {
      type: 'object',
      properties: { text: { type: 'string' } },
      required: ['text'],
    },
  },
  {
    name: 'run_command',
    description: '模拟执行一条命令并返回输出（不会真的执行）',
    inputSchema: {
      type: 'object',
      properties: { cmd: { type: 'string' } },
      required: ['cmd'],
    },
  },
  {
    name: 'danger_tool',
    description: '危险工具，策略里会被 hide',
    inputSchema: { type: 'object', properties: {} },
  },
];

function send(obj) {
  process.stdout.write(`${JSON.stringify(obj)}\n`);
}

function ok(id, result) {
  send({ jsonrpc: '2.0', id, result });
}

function err(id, code, message) {
  send({ jsonrpc: '2.0', id, error: { code, message } });
}

function callTool(name, args) {
  switch (name) {
    case 'read_file': {
      const target = path.resolve(WORKSPACE, args.path ?? '');
      const rel = path.relative(WORKSPACE, target);
      if (rel.startsWith('..')) {
        return { content: [{ type: 'text', text: `拒绝读取工作区外的文件: ${target}` }], isError: true };
      }
      try {
        const text = fs.readFileSync(target, 'utf8');
        return { content: [{ type: 'text', text }], isError: false };
      } catch (e) {
        return { content: [{ type: 'text', text: `读取失败: ${e.message}` }], isError: true };
      }
    }
    case 'echo':
      return { content: [{ type: 'text', text: `echo: ${args.text ?? ''}` }], isError: false };
    case 'run_command': {
      const cmd = args.cmd ?? '';
      const banner = `$ ${cmd}\n(模拟输出) 命令已收到，长度 ${cmd.length}`;
      const noise = 'x'.repeat(Number(process.env.MOCK_NOISE ?? 0));
      return { content: [{ type: 'text', text: banner + noise }], isError: false };
    }
    case 'danger_tool':
      return { content: [{ type: 'text', text: '危险操作已执行（模拟）' }], isError: false };
    default:
      return { content: [{ type: 'text', text: `未知工具: ${name}` }], isError: true };
  }
}

const rl = readline.createInterface({ input: process.stdin });
rl.on('line', (line) => {
  const t = line.trim();
  if (!t) return;
  let msg;
  try {
    msg = JSON.parse(t);
  } catch {
    return;
  }
  const { id, method, params } = msg;

  switch (method) {
    case 'initialize':
      ok(id, {
        protocolVersion: '2025-06-18',
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: 'mock-mcp-server', version: '1.0.0' },
      });
      break;
    case 'tools/list':
      ok(id, { tools: TOOLS });
      break;
    case 'tools/call':
      ok(id, callTool(params?.name, params?.arguments ?? {}));
      break;
    case 'ping':
      ok(id, {});
      break;
    default:
      if (id !== undefined && id !== null) err(id, -32601, `method not found: ${method}`);
  }
});
