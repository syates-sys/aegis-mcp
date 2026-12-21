# AegisMCP

[![CI](https://img.shields.io/badge/build-passing-brightgreen)](#快速上手)
[![Kernel](https://img.shields.io/badge/policy_kernel-Rust_312KB-orange)](#3-替换形式化验证内核verus--rattle)
[![Node](https://img.shields.io/badge/node-%3E%3D20.0.0-blue)](./package.json)
[![License](https://img.shields.io/badge/license-Apache--2.0-lightgrey)](./LICENSE)

[English](./README.md) | **简体中文**

**面向自主 AI Agent 的确定性零信任运行时防火墙与策略内核。**

**AegisMCP** 在协议层透明包裹任意 Model Context Protocol (MCP) 数据库或缓存服务——在工具调用真正触达基础设施前，通过 **312 KB 零依赖原生 Rust 策略内核**对 **SQL（MySQL / PostgreSQL）**、**MongoDB** 和 **Redis** 强制执行确定性、默认拒绝（Fail-Closed）的安全护栏，并在查询结果回流到大模型上下文前自动完成敏感凭据与 PII 脱敏。

```text
  AI 编程 / 运维 Agent（Claude Code · Cursor · Antigravity · 自研 Agent）
          │  MCP JSON-RPC（stdio / Streamable HTTP + Bearer RBAC）
          ▼
 ┌───────────────────────────────────────────────────────────────────┐
 │  AegisMCP 零信任安全边界                                           │
 │  ├─ 原生 Rust 策略内核（312 KB，零外部依赖，Fail-Closed）          │
 │  ├─ 单次加密绑定审批流 + 浏览器 Hold-and-Resume 挂起恢复控制台      │
 │  ├─ 结构化密钥 / PII 脱敏引擎（JSON · 混合文本 · TSV 表格）         │
 │  └─ SHA-256 哈希链防篡改审计账本（跨进程文件锁）                    │
 └───────────────────────────────────────────────────────────────────┘
          │  净化后的下游 RPC 调用
          ▼
  下游数据库 / 缓存 MCP 服务（MySQL · PostgreSQL · MongoDB · Redis）
```

---

## 核心架构与安全保证

1. **纵深防御确定性策略内核（`kernel-rs/` + `src/kernel/`）**
   - **默认拒绝（Fail-Closed）**：缺失或未知 `env`、非法参数结构、JSON-RPC 通知走私、批量数组绕过或内核异常一律返回 `DENY`。
   - **SQL（MySQL / PostgreSQL）**：`prod` 生产环境强制 `strict_read_only`（拦截 `;` 多语句堆叠、`/*!` 可执行注释、`/*+` 优化器 Hint、加锁读 `FOR UPDATE`、ANSI 引号走私、`pg_read_file` 等高危服务端函数以及 `` `mysql`.`user` `` 等系统表）；`test` 测试环境允许受控 `INSERT`/`UPDATE`/`DELETE`/`REPLACE`，但强制要求**顶层 `WHERE` 条件**（子查询内 `WHERE` 无法绕过）、支持 `allowedWriteTables` 可写表白名单，并彻底禁止 DDL。
   - **MongoDB**：`prod` 绝对只读；`test` 允许受控 CRUD，同时拦截 `updateMany`/`deleteMany` 空条件 `{}`、`.drop()`、`system.*` 系统集合、`$where`/`$function`/`$accumulator`/`$out`/`$merge`、`\u0024` 转义符走私以及原型链污染键。
   - **Redis**：永久封禁 `KEYS`、`FLUSHDB`、`FLUSHALL`、`EVAL`、`EVALSHA`、`SCRIPT`、`CONFIG`、`SHUTDOWN`、`REPLICAOF`、`MODULE`、`DEBUG` 及 `\r\n` 管道注入；强制限制 `SCAN COUNT` 在 `1..200` 范围内。
2. **透明 MCP 安全代理（`aegis proxy`）**
   - 支持双模式 stdio 帧解析（`--downstream-framing auto|newline|content-length`）。
   - 深度拆解 `queries: [...]` 批量查询并封堵混合参数走私；在数据进入大模型上下文前自动脱敏 `password`、`token`、`secret`、`api_key`、`phone`、`ssn`、`credit_card` 及 DSN 凭据，并在测试环境写操作后自动注入 `[VERIFY-REQUIRED]` 写后必核对指令。
3. **热更新 Policy-as-Code（`policy.example.yaml` / `.json`）**
   - 零依赖严格 YAML 解析器（拒绝 `!tag` 反序列化与 `&`/`*` 别名炸弹），内置 ReDoS 灾难性回溯正则校验，支持 `mtime` 自动热加载与 **Fail-Safe 故障保底**（配置文件写错时保留上一版有效策略）。
4. **单次加密绑定审批与挂起恢复控制台（`aegis dashboard`）**
   - 命中高危规则时自动签发短时效审批单（`apv_...`），与 `SHA-256(env|protocol|statement)` 强绑定（防重放、防篡改语句），支持**飞书 / Lark 交互式告警卡片**（`AEGIS_FEISHU_WEBHOOK` / `AEGIS_LARK_WEBHOOK`，可选 `AEGIS_FEISHU_SIGN_SECRET` 签名校验）、**Slack**（`AEGIS_SLACK_WEBHOOK`）与通用 Webhook（`AEGIS_WEBHOOK_URL`）实时推送告警。
   - 内置零依赖深色模式本地安全控制台（`127.0.0.1:17890`），防护 DNS 重绑定、CSRF 与存储型 XSS；开启 `--hold-approvals` 后，运维在浏览器点击 **Approve** 即可无感恢复挂起的 AI Agent 调用。
5. **多租户 Streamable HTTP 零信任网关与 RBAC（`aegis gateway`）**
   - 将下游数据库 MCP 服务集中托管在服务端，实现研发本机**零数据库明文凭据落地**；支持 `Bearer`（含 `sha256:<hex>` 摘要）鉴权、RBAC 角色权限（`sre_admin` / `qa_engineer` / `readonly_observer`）以及 60 秒滑动窗口写操作熔断（`maxMutationsPerMinute`）。
6. **防篡改审计账本（`aegis audit --verify`）**
   - 每次放行、拦截与审批决策均通过跨进程文件锁追加写入 `~/.aegis-mcp/audit.jsonl`，通过 `prevHash -> entryHash` SHA-256 哈希链确保事后不可抵赖与不可篡改。

---

## 快速上手

```bash
npm install
npm run verify:all   # 运行 Rust 单元测试 + Release 编译 + TypeScript 类型检查与 21 项 E2E 安全测试
```

### 1. 一键包裹任意 MCP 服务（Claude Code / Cursor / Antigravity）

无需修改原有数据库 MCP 服务端代码，直接在其外层套入 `aegis proxy`：

```json
{
  "mcpServers": {
    "db-protected": {
      "command": "node",
      "args": [
        "/abs/path/to/aegis-mcp/dist/src/cli.js",
        "proxy",
        "--policy", "/abs/path/to/aegis-mcp/policy.example.yaml",
        "--downstream-framing", "auto",
        "--",
        "node", "/abs/path/to/your-downstream-db-mcp.mjs"
      ]
    }
  }
}
```

### 2. 常用 CLI 命令

```bash
# 使用原生 Rust 策略内核评估单条语句
node dist/src/cli.js eval --env prod --proto sql "DELETE FROM users WHERE id = 1"
node dist/src/cli.js eval --env test --proto sql "UPDATE users SET status = 1 WHERE id = 1"

# 查看与审批高危操作工单
node dist/src/cli.js approvals
node dist/src/cli.js approve apv_xxxxxxxxxxxx --by sean

# 启动本地 Hold-and-Resume 安全审批控制台
node dist/src/cli.js dashboard --port 17890

# 一键实测飞书 / Lark / Slack Webhook 告警连通性与签名配置
node dist/src/cli.js test-webhook

# 校验 SHA-256 审计账本完整性（检测是否被人为篡改）
node dist/src/cli.js audit --verify
```

### 3. 替换形式化验证内核（Verus / Rattle）

通过环境变量 `AEGIS_KERNEL_BIN=/path/to/verified-kernel`，可无缝热插拔任意实现单行 JSON `stdin -> stdout` 协议的形式化验证策略内核：

```json
{"env":"prod","mode":"strict_read_only","protocol":"sql","statement":"SELECT 1"}
{"decision":"ALLOW","ruleId":"SQL_READ_ALLOW","reason":"Read query permitted","isMutation":false,"kernel":"verus-verified"}
```

---

## 开源协议

本项目基于 [Apache-2.0](./LICENSE) 协议开源。
