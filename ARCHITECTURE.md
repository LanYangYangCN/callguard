# CallGuard 架构说明

## 1. 全局拓扑

```text
  MCP Client (Claude Code / Cursor / 自研 Agent)
            │
            │  stdio: 一行一条 JSON-RPC 消息
            ▼
  ┌─────────────────────────────────────┐
  │            CallGuard                │
  │                                     │
  │  stdin  →  逐行解析 JSON-RPC         │
  │             │                       │
  │             ├─ 不是 tools/call → 透传 │
  │             └─ 是 tools/call  →       │
  │                    ↓                │
  │             decide()  准入决策      │
  │                    ↓                │
  │             budget.check() 预算前置  │
  │                    ↓                │
  │             confirm()  人工确认      │
  │                    ↓                │
  │             injectSecrets() 注入密钥 │
  │                    ↓                │
  │             redact()  出站脱敏       │
  │                    ↓                │
  │             forward  转发给 Server   │
  │                    ↓                │
  │             redact()  入站脱敏       │
  │                    ↓                │
  │             truncate / audit         │
  │                                     │
  │  stdout →  回写 JSON-RPC            │
  │  stderr →  自身日志（绝不写 stdout） │
  └─────────────────────────────────────┘
            │
            ▼
      MCP Server（子进程，协议字节级不变）
```

**为什么是 stdio 代理而不是 SDK 库：** MCP 的 stdio 传输是"一行一条 JSON-RPC 消息"
（不是 LSP 的 `Content-Length` 分帧），因此行级解析就够用，**零第三方依赖**即可实现。
用代理的收益是 MCP Server 与 Agent 两侧都不用改一行代码 —— 这是让安全策略真正落地的关键。

## 2. 模块职责

| 模块 | 职责 | 关键约束 |
|---|---|---|
| `src/proxy.mjs` | 网关核心。拉起 Server 子进程、接管两端 stdio、跑决策流水线 | 唯一的 I/O 编排点 |
| `src/msg.mjs` | JSON-RPC / MCP 消息基础工具：行解析、错误码、结果抽取 | 错误码用保留区间 `-32000 ~ -32099` |
| `src/policy.mjs` | 策略加载 / 校验 / 归一化 | 策略是纯数据，**代码里不写业务常量** |
| `src/decide.mjs` | 决策引擎：`allow` / `deny` / `ask` | 先拒后放，见 §3 |
| `src/matcher.mjs` | 参数匹配器（path / string / enum / number） | 路径比较一律先 `path.resolve` |
| `src/regexflags.mjs` | 内联标志翻译（`(?i)` / `(?i:...)`） | 独立模块，便于单测 |
| `src/redact.mjs` | 脱敏引擎：内置检测器 + 自定义规则 | 稳定指纹替换 |
| `src/secrets.mjs` | 密钥占位符解析与注入 | Agent 侧只见占位符 |
| `src/budget.mjs` | 会话预算：调用次数 / 字节数 | 超限报错，不静默截断 |
| `src/audit.mjs` | JSONL 审计日志 | 写失败不打断会话 |
| `src/prompt.mjs` | 人工确认（`/dev/tty` 上的 y/n） | 无 TTY 一律 fail-closed |
| `src/logger.mjs` | 结构化日志 | **只写 stderr** |
| `src/cli.mjs` | 命令行入口 | `run` / `explain` / `check` / `summary` / `init` |

## 3. 决策流水线

`handleToolCall()` 的执行顺序是刻意设计的：

```text
 1. decide()              算出 action（allow / deny / ask）+ 违规明细
 2. budget.check()        预算前置检查 —— 放在最前，避免白跑一次昂贵调用
 3. confirm()             action==='ask' 时要人工确认
 4. deny 拦截             action==='deny' → 回 JSON-RPC error，请求不抵达 Server
 5. injectSecrets()       占位符 → 真实值，并登记进脱敏规则
 6. 转发                  给 Server
 7. redact + truncate     入站脱敏、超 maxResultBytes 则截断
 8. audit.record()        落审计
```

两个关键设计：

- **预算在决策之后、转发之前检查。** 先做便宜的预算判定，再做可能要等人交互的 `ask`。
- **`deny` 直接回错误，请求根本不发给 Server。** 这是"拦截"与"事后审计"的本质区别：
  被拒的工具调用在服务端没有产生任何副作用。

### 决策顺序（先拒后放）

```text
全局 denyPatterns  →  deny
工具级 denyPatterns →  deny
argRules 校验失败   →  onViolation（默认 deny）
工具 action        →  allow / deny / ask
未配置的工具        →  defaultAction（默认 deny，fail-closed）
```

## 4. 失败模式与降级

| 故障 | 行为 | 理由 |
|---|---|---|
| 策略文件读不到 / 非法 JSON | 启动即失败，抛 `PolicyError` | 策略解析失败必须 fail-fast |
| 策略里正则非法 | 抛 `PolicyError`（含原始 pattern 与引擎报错） | 静默忽略一条 deny 规则 = 安全漏洞 |
| 没有 TTY 却命中 `ask` | **拒绝** | fail-closed：没人看着不自动放行 |
| 密钥来源读不到 | 回 JSON-RPC error，请求不转发 | 不能用空值糊弄过去 |
| 审计写盘失败 | 静默丢弃该条审计，会话继续 | 审计不能拖垮主链路 |
| 上游 Server 崩溃 | 转发原始错误给客户端 | 保留可观测性 |

## 5. 密钥流转

```text
   Agent                    CallGuard                   MCP Server
     │                          │                            │
     │  Authorization:          │                            │
     │  "Bearer {{secret:api}}" │                            │
     │─────────────────────────▶│                            │
     │                          │ 1. findPlaceholders()       │
     │                          │ 2. resolveSecret() 读 env   │
     │                          │ 3. injectSecrets() 替换      │
     │                          │ 4. redact.addLiteral() 登记 │
     │                          │                            │
     │                          │  Authorization: Bearer sk-..│
     │                          │───────────────────────────▶│
     │                          │                            │
     │                          │◀────── result 含 sk-.. ────│
     │                          │ 5. redactString() 抹掉      │
     │  result 含 [REDACTED:..] │                            │
     │◀─────────────────────────│                            │
```

第 4 步是关键：注入进去的真实值**立刻**注册成一条按明文精确匹配的脱敏规则，
所以它即使被 Server 原样回显，也会在返回给 Agent 之前被抹掉。

## 6. 为什么自己实现 `(?i)` 翻译

Node 22 自带的 V8 尚未实现 RegExp Modifiers 提案：

```js
new RegExp('(?i)abc')   // ✗ Invalid group
new RegExp('(?i:abc)')  // ✗ Invalid group
```

但 `(?i)` 是策略 DSL 里最自然的写法。`src/regexflags.mjs` 的做法：

- **前导全局标志** `(?i)` → 翻译成 `flags='i'`，语义完全等价。
- **作用域标志** `(?i:...)` → 把组内 ASCII 字母展开成大小写字符类
  （`abc` → `[aA][bB][cC]`，`[a-z]` → `[a-zA-Z]`）。

展开而不是加全局 `i` 标志，是为了**不污染作用域外**的部分。
分组编号与反向引用 `\1` 不受影响（展开不新增捕获组）。

## 7. 扩展点

- **自定义脱敏规则**：`redact.patterns[]`，用 `re` + 可选 `group` 指定只替换命中组。
- **自定义日志**：`createLogger({ level, json })`，或直接调用 `createGateway()` 时传入自己的 logger。
- **自定义确认器**：`createGateway({ confirm })` —— 接自己的审批系统（Slack / 审批流 / 人机协同）。
- **当库用**：`import { createGateway, loadPolicy, decide } from 'callguard'`，
  嵌进自研 Agent 复用策略引擎与脱敏引擎。
