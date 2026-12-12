# CallGuard

> MCP 工具调用策略网关 —— 在 JSON-RPC 边界拦截 `tools/call`，做准入控制、密钥脱敏与注入、预算限制与可重放审计。

**零依赖**（只用 Node.js 标准库）· **MIT** · Node.js ≥ 20.11

---

## 1. 它解决什么痛点

MCP（Model Context Protocol）让 Agent 可以调用任意工具，但协议本身**只负责传输，不负责授权**。一旦把 MCP Server 挂进 Claude Code / Cursor / 自研 Agent，就出现四个现实问题：

| 痛点 | 现实表现 | CallGuard 的处理 |
|---|---|---|
| **越权调用** | Agent 调 `run_command("rm -rf /")`，MCP Server 来者不拒 | 在 `tools/call` 边界做准入控制：`allow` / `deny` / `ask` |
| **密钥扩散** | API Key 写进 Agent 上下文 → 进对话历史 → 进审计日志 | Agent 侧只见 `{{secret:NAME}}` 占位符，网关转发前才注入真实值，并立即登记脱敏 |
| **花费失控** | Agent 死循环调用，token / 调用次数悄悄烧穿 | 会话预算（调用次数 + 字节数），超限返回明确错误而不是静默截断 |
| **事后说不清** | 出了问题只看到"Agent 好像干了件事"，无法复核 | JSONL 审计日志，每条记录足够**重放决策** |

**关键点：CallGuard 不需要改动 MCP Server，也不需要改动 Agent。** 它是一个 stdio 代理，
拓扑是 `Agent ──stdio──▶ CallGuard ──stdio──▶ MCP Server`，两端协议字节级不变。

---

## 2. 快速开始

```bash
cd callguard

# 1) 生成一份可用的示例策略
node bin/callguard.mjs init --out policy.json

# 2) 看看某个工具在当前策略下会怎么判
node bin/callguard.mjs explain --policy policy.json run_command \
  --args '{"cmd":"rm -rf / --no-preserve-root"}'

# 3) 以网关身份启动你的 MCP Server
node bin/callguard.mjs run --policy policy.json --audit audit.jsonl \
  -- node ./my-mcp-server.js
```

在 Claude Code / Cursor 里接上，只需要把 MCP 配置的 `command` 改成网关：

```json
{
  "mcpServers": {
    "my-server": {
      "command": "node",
      "args": [
        "/abs/path/callguard/bin/callguard.mjs", "run",
        "--policy", "/abs/path/policy.json",
        "--audit", "/abs/path/audit.jsonl",
        "--", "node", "/abs/path/my-mcp-server.js"
      ]
    }
  }
}
```

> 建议用绝对路径。网关从 `stdin` 读客户端消息、从 `stdout` 回消息，
> **自身所有日志一律写 stderr**，不会污染协议通道。

---

## 3. 命令

| 命令 | 作用 |
|---|---|
| `run --policy <file> [--server ...]` | 以网关身份启动 MCP Server，拦截 `tools/call` |
| `explain --policy <file> <tool> [--args '<json>']` | 解释某个工具在当前策略下的判定（不启动 Server） |
| `check --policy <file> --audit <file>` | 用新策略**重放**历史审计，检测策略漂移 |
| `summary --audit <file>` | 汇总审计统计（按工具/决策分布、耗时、预算） |
| `init [--out <file>]` | 生成一份可用的示例策略 |

`run` 的常用选项：

| 选项 | 说明 |
|---|---|
| `--workspace <dir>` | 工作区绝对路径，默认当前目录。`${workspace}` 占位符按它解析 |
| `--audit <file>` | 审计日志输出路径（JSONL） |
| `--dry-run` | 只评估不拦截：`deny`/`ask` 照常放行，但审计里标 `would_deny` |
| `--auto-approve` | 自动同意所有 `ask`。**仅建议在 CI 的隔离环境里使用** |
| `--no-audit-args` | 审计日志里不记录参数 |
| `--audit-preview` | 审计日志里记录结果预览（截断到 200 字节） |
| `--log-level <level>` | `silent`/`error`/`warn`/`info`/`debug` |

---

## 4. 策略文件

策略是**纯 JSON**，所有行为由它决定 —— 代码里没有业务常量。完整 schema 见
[`policy.schema.json`](./policy.schema.json)。

```jsonc
{
  "version": 1,
  "defaultAction": "deny",          // 未配置的工具默认拒绝（fail-closed）
  "tools": {
    "read_file": {
      "action": "allow",
      "argRules": {
        "path": { "type": "path", "within": ["${workspace}"], "required": true }
      },
      "maxResultBytes": 4096
    },
    "run_command": {
      "action": "ask",
      "denyPatterns": ["(?i)rm\\s+-rf\\s+/", "(?i)curl[^|]*\\|\\s*(ba)?sh"],
      "argRules": { "cmd": { "type": "string", "maxLength": 2000 } }
    },
    "danger_tool": { "action": "deny", "hide": true }
  },
  "redact": {
    "mode": "both",                  // args | result | both
    "disabled": [],
    "patterns": [{ "name": "internal_token", "re": "INTERNAL-[A-Za-z0-9]{8,}" }]
  },
  "secrets": {
    "demo_token": { "env": "CALLGUARD_DEMO_TOKEN" }
  },
  "budget": { "maxCalls": 50, "maxResultBytes": 8192 },
  "audit": { "includeArgs": true, "includeResultPreview": false, "maxPreviewBytes": 200 }
}
```

### 4.1 决策顺序（先拒后放）

1. 全局 `denyPatterns` 命中任意字符串参数 → **deny**
2. 工具级 `denyPatterns` 命中 → **deny**
3. `argRules` 校验失败 → 走 `onViolation`（默认 deny）
4. 取工具 `action`；未配置则落到 `defaultAction`

### 4.2 参数规则类型

| type | 可用字段 |
|---|---|
| `path` | `within` / `outside`（支持 `${workspace}`、`~`）、`required` |
| `string` | `equals` / `notEquals` / `contains` / `notContains` / `matches` / `notMatches` / `minLength` / `maxLength` / `nullable` |
| `enum` | `values` |
| `number` | `min` / `max` |

`type` 可省略，省略时按字段值类型猜测（数字 → number，字符串 → string）。

### 4.3 正则：支持 `(?i)` 内联标志

JS 的 `RegExp` 原生**不支持** `(?i)` / `(?i:...)`（RegExp Modifiers 提案在 Node 22 的 V8 上尚未落地），
但策略文件里写 `(?i)rm\s+-rf` 是最自然的写法，也方便从别的工具的规则集直接抄。

CallGuard 自带 `src/regexflags.mjs` 在构造 `RegExp` 前把它翻译掉：

| 写法 | 翻译结果 |
|---|---|
| `(?i)abc` | `flags='i'`，`source='abc'` |
| `(?i:abc)` | `(?:[aA][bB][cC])` —— 组内字母展开成大小写字符类 |
| `(?i)(?m:abc)` | 两者同时生效 |
| `(?i:a(?-i:B)c)` | 内层显式恢复大小写敏感 |

> 已知边界：作用域标志只对 ASCII 做大小写折叠，不处理 Unicode 等价大小写；
> 作用域里的 `m` / `s` 语义不精确（会被提升为全局标志）。

---

## 5. 密钥处理

Agent 侧**永远只看到占位符**：

```jsonc
// 策略里声明来源
"secrets": { "api_token": { "env": "OPENAI_API_KEY" } }

// Agent 的工具参数里写占位符
{ "headers": { "Authorization": "Bearer {{secret:api_token}}" } }
```

网关在把请求转发给 MCP Server **之前**才把真实值注入进去，并立刻把这个真实值
注册进脱敏规则 —— 保证它不会出现在返回内容或审计日志里。

来源支持三种：`{"env": "NAME"}`（环境变量）、`{"file": "/path"}`（文件，自动去尾部换行）、
`{"literal": "xxx"}`（直接写在策略里，**不推荐**）。

### 内置脱敏检测器

`private_key` · `anthropic_key` · `openai_key` · `github_token` · `github_pat` ·
`aws_access_key` · `google_api_key` · `slack_token` · `jwt` · `url_basic_auth` ·
`bearer_token` · `assigned_secret`

替换采用**稳定指纹**：同一个密钥在不同位置被替换成同一个 token，Agent 仍能判断
"这两处是同一个密钥"，但拿不到明文。

```text
DATABASE_PASSWORD=hunter2hunter2
→ DATABASE_PASSWORD=[REDACTED:assigned_secret#3f7a1c92]
```

> `assigned_secret` 用 `(?<![A-Za-z0-9])` 而不是 `\b` 做前缀锚定 ——
> `\b` 在 `_` 与字母之间不成立，否则 `DATABASE_PASSWORD`、`AWS_SECRET_ACCESS_KEY`
> 这类最常见的命名会全部漏检。

---

## 6. 审计与策略漂移

审计日志是 JSONL，一行一条决策记录：

```json
{"seq":1,"ts":"2026-12-10T04:51:12.881Z","tool":"run_command","decision":"deny","reason":"命中工具 run_command 的禁止模式 (?i)rm\\s+-rf\\s+/","rule":"执行类命令需要人工确认","violations":[{"kind":"denyPattern","detail":"参数 cmd 命中 (?i)rm\\s+-rf\\s+/：rm -rf /"}],"durationMs":1,"budget":{"calls":1,"bytes":0}}
```

每条记录包含**足够重放决策**的信息，所以可以拿新策略去跑旧审计：

```bash
# 老策略放行了 dangerously_write，新策略要 deny —— 漂移被立刻发现
node bin/callguard.mjs check --policy new-policy.json --audit audit.jsonl
```

---

## 7. 依赖

**运行时依赖：无。** 只用 Node.js 标准库（`node:fs` / `node:path` / `node:crypto` / `node:readline`）。

| 项 | 值 |
|---|---|
| Node.js | ≥ 20.11（开发与测试用 v22.23） |
| 运行时依赖 | 0 |
| 开发依赖 | 0 |
| 测试 | `node:test`（内置） |

---

## 8. 运行与测试

```bash
# 全量测试（59 个用例）
npm test

# 端到端演示：起一个 mock MCP Server，走完整网关链路
npm run demo

# 单独起 mock MCP Server，手动用网关连它
npm run fixture
```

`npm run demo` 会拉起**真实的网关进程 + 真实的 mock MCP Server**，用真实 JSON-RPC 消息
走完整链路，依次演示 9 个场景：

1. `tools/list` 里被 `hide` 的工具不出现在列表
2. 读取工作区内文件 → allow
3. 读取工作区外文件（`/etc/passwd`）→ deny
4. 危险命令 `rm -rf /` → deny（命中 `(?i)` 内联标志的 denyPattern）
5. 密钥占位符注入：服务端收到真实值，Agent 侧已被脱敏
6. 入站脱敏：服务端回显的明文密钥被抹掉
7. 会话预算超限 → 返回错误码 `-32002`
8. 审计日志落盘，每条决策可复核
9. 拿新策略重放历史审计 → 检出策略漂移

---

## 9. 架构

见 [ARCHITECTURE.md](./ARCHITECTURE.md)。

---

## 10. 已知限制

- **只管 `tools/call`。** `resources/read`、`prompts/get` 等方法目前是透传的。
- **`ask` 在无 TTY 环境一律拒绝。** CI / 后台服务 / Agent 常驻运行时没有 `/dev/tty`，
  网关会 fail-closed 拒绝而不是"没人看着就自动放行"。
- **正则作用域标志只覆盖 ASCII。** 见 §4.3。
- **审计日志写失败不打断会话。** 磁盘满时静默丢弃审计行（会话本身继续）。

---

## 11. License

MIT
