#!/usr/bin/env node
import { main } from '../src/cli.mjs';

// 不用 process.exit()：管道场景下 stdout 是异步写的，process.exit() 会
// 丢掉还没 flush 的输出（`callguard scan --text ... | jq` 拿到半截 JSON）。
// 统一用 process.exitCode + 自然退出。
process.exitCode = (await main()) ?? 0;
