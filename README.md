# AegisMCP

[![CI](https://img.shields.io/badge/build-passing-brightgreen)](#quick-start)
[![Kernel](https://img.shields.io/badge/policy_kernel-Rust_312KB-orange)](#3-swapping-in-a-formally-verified-kernel-verus--rattle)
[![Node](https://img.shields.io/badge/node-%3E%3D20.0.0-blue)](./package.json)
[![License](https://img.shields.io/badge/license-Apache--2.0-lightgrey)](./LICENSE)

**English** | [简体中文](./README.zh-CN.md)

**Deterministic Zero-Trust Runtime Firewall & Policy Kernel for Autonomous AI Agents.**

**AegisMCP** wraps any Model Context Protocol (MCP) database or cache server at the wire level—enforcing fail-closed guardrails over **SQL (MySQL / PostgreSQL)**, **MongoDB**, and **Redis** before tool calls ever reach infrastructure, and scrubbing secrets/PII before query payloads re-enter the LLM context window.

```text
  AI Coding / Ops Agent (Claude Code · Cursor · Antigravity · Custom)
          │  MCP JSON-RPC (stdio / Streamable HTTP + Bearer RBAC)
          ▼
 ┌───────────────────────────────────────────────────────────────────┐
 │  AegisMCP Security Boundary                                       │
 │  ├─ Native Rust Policy Kernel (312 KB, zero deps, fail-closed)    │
 │  ├─ Single-Use Statement-Bound Approvals + Hold-and-Resume UI     │
 │  ├─ Structured Secret / PII Redactor (JSON · Mixed Text · TSV)    │
 │  └─ Tamper-Evident SHA-256 Hash-Chained Audit Ledger              │
 └───────────────────────────────────────────────────────────────────┘
          │  Sanitized downstream RPC
          ▼
  Downstream Database / Cache MCP Server (MySQL · Postgres · Mongo · Redis)
```

---

## Architecture & Guarantees

1. **Defense-in-Depth Deterministic Policy Kernel (`kernel-rs/` + `src/kernel/`)**
   - **Fail-Closed by Construction**: Missing or unknown `env`, malformed arguments, notification smuggling, or kernel faults always evaluate to `DENY`.
   - **SQL (`MySQL` / `PostgreSQL`)**: `prod` enforces `strict_read_only` (blocks `;` multi-statements, `/*!` executable comments, `/*+` optimizer hints, locking reads, ANSI quote smuggling, dangerous server functions like `pg_read_file`, and system tables such as `` `mysql`.`user` ``). `test` permits guarded `INSERT`/`UPDATE`/`DELETE`/`REPLACE` while requiring a **top-level `WHERE` clause** (subquery `WHERE` cannot bypass), enforcing `allowedWriteTables` allowlists, and blocking DDL.
   - **MongoDB**: `prod` is strictly read-only; `test` allows CRUD while blocking empty `{}` filters on `updateMany`/`deleteMany`, `.drop()`, `system.*` collections, `$where`/`$function`/`$accumulator`/`$out`/`$merge`, `\u0024` escape smuggling, and prototype pollution keys.
   - **Redis**: Permanently blocks `KEYS`, `FLUSHDB`, `FLUSHALL`, `EVAL`, `EVALSHA`, `SCRIPT`, `CONFIG`, `SHUTDOWN`, `REPLICAOF`, `MODULE`, `DEBUG`, and `\r\n` command pipelining; caps `SCAN COUNT` to `1..200`.
2. **Transparent MCP Security Proxy (`aegis proxy`)**
   - Dual-mode stdio framing (`--downstream-framing auto|newline|content-length`).
   - Inspects batch `queries: [...]` payloads, blocks hybrid argument smuggling, masks sensitive fields (`password`, `token`, `secret`, `api_key`, `phone`, `ssn`, `credit_card`, DSN credentials), and injects `[VERIFY-REQUIRED]` after test mutations.
3. **Hot-Reload Policy-as-Code (`policy.example.yaml` / `.json`)**
   - Zero-dependency strict YAML parser (rejects `!tag` deserialization and `&`/`*` alias expansion) with ReDoS-safe regex validation and fail-safe `mtime` hot-reload.
4. **Cryptographic Single-Use Approvals & Hold-and-Resume Console (`aegis dashboard`)**
   - High-risk operations mint short-lived tickets (`apv_...`) bound to `SHA-256(env|protocol|statement)` with **Lark / Feishu** (`AEGIS_LARK_WEBHOOK` / `AEGIS_FEISHU_WEBHOOK`, optional HMAC signing via `AEGIS_LARK_SIGN_SECRET` / `AEGIS_FEISHU_SIGN_SECRET`), **Slack** (`AEGIS_SLACK_WEBHOOK`), and generic webhook (`AEGIS_WEBHOOK_URL`) alerts.
   - Dark-mode local Web Console (`127.0.0.1:17890`) hardened against DNS rebinding, CSRF, and Stored XSS; approve in browser to resume suspended agent tool calls seamlessly (`--hold-approvals`).
5. **Multi-Tenant Streamable HTTP Zero-Trust Gateway (`aegis gateway`)**
   - Centralizes database credentials away from developer workstations with `Bearer` (`sha256:<hex>`) authentication, RBAC roles (`sre_admin`, `qa_engineer`, `readonly_observer`), and sliding-window mutation circuit breakers (`maxMutationsPerMinute`).
6. **Tamper-Evident Audit Ledger (`aegis audit --verify`)**
   - Cross-process locked JSONL ledger (`~/.aegis-mcp/audit.jsonl`) linked via `prevHash -> entryHash` SHA-256 chains.

---

## Quick Start

```bash
npm install
npm run verify:all   # Runs Rust cargo test + release build + TypeScript typecheck & 21 E2E security suites
```

### 1. Wrap Any MCP Server (Claude Code / Cursor / Antigravity)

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

### 2. CLI Reference

```bash
# Deterministic policy evaluation (backed by native Rust kernel)
node dist/src/cli.js eval --env prod --proto sql "DELETE FROM users WHERE id = 1"
node dist/src/cli.js eval --env test --proto sql "UPDATE users SET status = 1 WHERE id = 1"

# Manage cryptographic approval tickets
node dist/src/cli.js approvals
node dist/src/cli.js approve apv_xxxxxxxxxxxx --by sean

# Launch local Hold-and-Resume Security Console
node dist/src/cli.js dashboard --port 17890

# Send a live connectivity self-test to configured Lark/Feishu/Slack webhooks
node dist/src/cli.js test-webhook

# Verify SHA-256 hash-chained audit ledger integrity
node dist/src/cli.js audit --verify
```

### 3. Swapping in a Formally Verified Kernel (Verus / Rattle)

Point `AEGIS_KERNEL_BIN=/path/to/verified-kernel` to swap in any formally verified binary implementing the single-line JSON `stdin -> stdout` ABI:

```json
{"env":"prod","mode":"strict_read_only","protocol":"sql","statement":"SELECT 1"}
{"decision":"ALLOW","ruleId":"SQL_READ_ALLOW","reason":"Read query permitted","isMutation":false,"kernel":"verus-verified"}
```

---

## License

Licensed under [Apache-2.0](./LICENSE).
