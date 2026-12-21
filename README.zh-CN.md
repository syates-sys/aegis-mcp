# AegisMCP

[![CI](https://img.shields.io/badge/build-passing-brightgreen)](#快速上手)
[![Kernel](https://img.shields.io/badge/policy_kernel-Rust_312KB-orange)](#3-替换形式化验证内核verus--rattle)
[![Node](https://img.shields.io/badge/node-%3E%3D20.0.0-blue)](./package.json)
[![npm](https://img.shields.io/npm/v/%40syates-sys%2Faegis-mcp?color=cb3837)](https://www.npmjs.com/package/@syates-sys/aegis-mcp)
[![License](https://img.shields.io/badge/license-Apache--2.0-lightgrey)](./LICENSE)
[![AegisMCP MCP server](https://glama.ai/mcp/servers/syates-sys/aegis-mcp/badges/score.svg)](https://glama.ai/mcp/servers/syates-sys/aegis-mcp)

[English](./README.md) | **简体中文**

**面向自主 AI Agent 的确定性零信任运行时防火墙与策略内核。**

**AegisMCP** 在协议层透明包裹任意 Model Context Protocol (MCP) 数据库或缓存服务——在工具调用真正触达基础设施前，通过 **312 KB 零依赖原生 Rust 策略内核**对 **SQL（MySQL / PostgreSQL）**、**MongoDB** 和 **Redis** 强制执行确定性、默认拒绝（Fail-Closed）的安全护栏，并在查询结果回流到大模型上下文前自动完成敏感凭据与 PII 脱敏。

![AegisMCP 零信任安全控制台预览](./assets/console-preview.svg)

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
   - **常驻异步 Rust `--daemon` 协进程**：消除 `spawnSync` 事件循环阻塞（`~0.02 ms/op` 流式 IPC，崩溃自动拉起、超时默认拒绝）。
   - **SQL（MySQL / PostgreSQL）**：`prod` 生产环境强制 `strict_read_only`（拦截 `;` 多语句堆叠、`/*!` 可执行注释、`/*+` 优化器 Hint、PostgreSQL `$$...$$` / `$tag$...$tag$` 美元引号走私、`DO $$...$$` / `COPY ... PROGRAM`、加锁读 `FOR UPDATE`、ANSI 引号走私、`pg_read_file` 及 `` `mysql`.`user` `` / `pg_shadow` 系统表）；`test` 测试环境允许受控 DML，但强制要求**顶层非永真 `WHERE` 条件**（精准拦截 `WHERE 1=1`、`WHERE true`、`WHERE 'a'='a'`、`WHERE id = id` 与 `OR 1=1`，同时兼容 ORM 常见的 `WHERE 1=1 AND id = 42`），支持 `allowedWriteTables` 白名单并禁止 DDL。
   - **MongoDB**：`prod` 绝对只读；`test` 允许受控 CRUD，同时拦截 `updateMany`/`deleteMany` 空条件 `{}`、`.drop()`、`system.*` 系统集合、`$where`/`$function`/`$accumulator`/`$out`/`$merge`、`\u0024` 转义符走私以及原型链污染键。
   - **Redis**：永久封禁 `KEYS`、`FLUSHDB`、`FLUSHALL`、`EVAL`、`EVALSHA`、`SCRIPT`、`CONFIG`、`SHUTDOWN`、`REPLICAOF`、`MODULE`、`DEBUG` 及 `\r\n` 管道注入；强制限制 `SCAN COUNT` 在 `1..200` 范围内。
2. **通用 MCP 安全代理与未知工具零信任拦截（`aegis proxy`）**
   - **主流社区 MCP 零改造开箱即用**：通过 `--default-env prod`（或 `aegis.yaml` 中的 `defaultEnv`），无需下游工具具备 `env` 参数即可直接包裹 `@modelcontextprotocol/server-postgres`、`mcp-server-mysql`、`mongodb-mcp-server`、`@modelcontextprotocol/server-redis` 等官方 MCP 服务。
   - **非标准结构化参数与严格模式（`--strict-tools`）**：自动识别并合成 ORM 风格参数（如 `{ table: "users", action: "delete", id: 1 }`）、结构化 Mongo/Redis 工具调用，并支持 `unknownToolPolicy: "deny"` 严格白名单模式，彻底封堵未知参数透传盲区。
   - **全格式返参脱敏**：在数据进入大模型上下文前自动脱敏 JSON、混合文本与 TSV 表格中的 `password`、`token`、`secret`、`api_key`、`phone`、`ssn`、`credit_card` 及 DSN 凭据。
3. **热更新 Policy-as-Code（`policy.example.yaml` / `.json`）**
   - 零依赖严格 YAML 解析器（拒绝 `!tag` 反序列化与 `&`/`*` 别名炸弹），内置 ReDoS 灾难性回溯正则校验，支持 `mtime` 自动热加载与 **Fail-Safe 故障保底**（配置文件写错时保留上一版有效策略）。
4. **单次加密绑定审批与挂起恢复控制台（`aegis dashboard`）**
   - 命中高危规则时自动签发短时效审批单（`apv_...`），与 `SHA-256(env|protocol|statement)` 强绑定（防重放、防篡改语句），支持**飞书 / Lark 交互式告警卡片**（`AEGIS_FEISHU_WEBHOOK` / `AEGIS_LARK_WEBHOOK`，可选 `AEGIS_FEISHU_SIGN_SECRET` 签名校验）、**Slack**（`AEGIS_SLACK_WEBHOOK`）与通用 Webhook（`AEGIS_WEBHOOK_URL`）实时推送告警。
   - 内置零依赖深色模式本地安全控制台（`127.0.0.1:17890`），防护 DNS 重绑定、CSRF 与存储型 XSS；开启 `--hold-approvals` 后，运维在浏览器点击 **Approve** 即可无感恢复挂起的 AI Agent 调用。
5. **多租户 Streamable HTTP 零信任网关与子进程自愈（`aegis gateway`）**
   - 将下游数据库 MCP 服务与凭据集中托管在远端网关（避免拥有宿主机 Shell 权限的本地 Agent 绕过本地代理直连数据库），内置**下游子进程崩溃自动拉起（Self-Healing Supervisor）**、`Bearer`（含 `sha256:<hex>` 摘要）鉴权、RBAC 角色权限与写操作频率熔断。
6. **O(1) 常数级防篡改审计账本（`aegis audit --verify`）**
   - 采用文件尾部寻址（Tail-Seek）与内存游标缓存，在百万行级 `~/.aegis-mcp/audit.jsonl` 下依然保持 `O(1)` 常数级写入与控制台轮询延迟，并通过 `prevHash -> entryHash` SHA-256 哈希链确保不可篡改。

---

## 10 秒免安装极速上手（`npx` 一键即用）

内置 **macOS（Apple Silicon & Intel）、Linux x64、Windows x64** 四大平台**预编译原生 Rust 策略内核**——无需 `git clone`，本机也无需安装 Rust 编译环境：

```bash
# 1. 一键生成 aegis.yaml 策略文件并打印可直接粘贴到 Cursor / Claude Code / Antigravity 的配置片段
npx -y @syates-sys/aegis-mcp init --preset postgres --env prod

# 2. 运行环境与安全自检（实测常驻 Rust 内核微秒级延迟、策略合法性与审计哈希链完整性）
npx -y @syates-sys/aegis-mcp doctor
```

### 1. 一行配置包裹任意 MCP 服务（Claude Code / Cursor / Antigravity）

无需修改原有数据库 MCP 服务端代码，直接在其外层套入 `npx -y @syates-sys/aegis-mcp proxy`：

```json
{
  "mcpServers": {
    "postgres-prod-protected": {
      "command": "npx",
      "args": [
        "-y",
        "@syates-sys/aegis-mcp",
        "proxy",
        "--default-env", "prod",
        "--downstream-framing", "auto",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-postgres", "postgresql://readonly@localhost:5432/mydb"
      ]
    }
  }
}
```

### 2. 常用 CLI 命令（支持免安装 `npx` 或 `npm i -g @syates-sys/aegis-mcp` 后直接运行 `aegis`）

```bash
# 使用常驻原生 Rust 策略内核评估单条语句
npx -y @syates-sys/aegis-mcp eval --env prod --proto sql "DELETE FROM users WHERE id = 1"
npx -y @syates-sys/aegis-mcp eval --env test --proto sql "UPDATE users SET status = 1 WHERE id = 1"

# 启动本地暗黑模式 Hold-and-Resume 安全审批控制台（127.0.0.1:17890）
npx -y @syates-sys/aegis-mcp dashboard --port 17890

# 查看与审批高危操作工单
npx -y @syates-sys/aegis-mcp approvals
npx -y @syates-sys/aegis-mcp approve apv_xxxxxxxxxxxx --by sean

# 一键实测飞书 / Lark / Slack Webhook 告警连通性与签名配置
npx -y @syates-sys/aegis-mcp test-webhook

# 校验 SHA-256 审计账本完整性（检测是否被人为篡改）
npx -y @syates-sys/aegis-mcp audit --verify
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
