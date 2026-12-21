# AegisMCP

[![CI](https://img.shields.io/badge/build-passing-brightgreen)](#quick-start)
[![Kernel](https://img.shields.io/badge/policy_kernel-Rust_312KB-orange)](#3-swapping-in-a-formally-verified-kernel-verus--rattle)
[![Node](https://img.shields.io/badge/node-%3E%3D20.0.0-blue)](./package.json)
[![npm](https://img.shields.io/npm/v/%40syates-sys%2Faegis-mcp?color=cb3837)](https://www.npmjs.com/package/@syates-sys/aegis-mcp)
[![License](https://img.shields.io/badge/license-Apache--2.0-lightgrey)](./LICENSE)
[![AegisMCP MCP server](https://glama.ai/mcp/servers/syates-sys/aegis-mcp/badges/score.svg)](https://glama.ai/mcp/servers/syates-sys/aegis-mcp)

**English** | [简体中文](./README.zh-CN.md)

**Deterministic Zero-Trust Runtime Firewall & Policy Kernel for Autonomous AI Agents.**

**AegisMCP** wraps any Model Context Protocol (MCP) server at the wire level—enforcing deterministic, fail-closed guardrails over **SQL (MySQL / PostgreSQL / SQLite)**, **MongoDB**, **Redis**, **Filesystem (`fs`)**, and **Terminal (`shell`)** tools before calls reach infrastructure, stripping **MCP Tool-Poisoning & Indirect Prompt-Injection** payloads, and scrubbing secrets/PII before responses enter the LLM context window.

![AegisMCP Zero-Trust Security Console](./assets/console-preview.svg)

```text
  AI Coding / Ops Agent (OpenAI Codex · Claude Code · Cursor · Cline · Antigravity)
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
   - **Persistent Async Rust `--daemon` Co-Process**: Zero `spawnSync` event-loop stalls (~0.02 ms/op streaming IPC with automatic crash respawn & fail-closed timeouts).
   - **SQL (`MySQL` / `PostgreSQL`)**: `prod` enforces `strict_read_only` (blocks `;` multi-statements, `/*!` executable comments, `/*+` optimizer hints, PostgreSQL `$$...$$` / `$tag$...$tag$` dollar-quote smuggling, `DO $$...$$` / `COPY ... PROGRAM`, locking reads, ANSI quote smuggling, `pg_read_file`, and system tables like `` `mysql`.`user` `` / `pg_shadow`). `test` permits guarded DML while requiring a **top-level non-tautological `WHERE` clause** (blocks `WHERE 1=1`, `WHERE true`, `WHERE 'a'='a'`, `WHERE id = id`, and `OR 1=1` while preserving ORM `WHERE 1=1 AND id = 42`), enforcing `allowedWriteTables`, and blocking DDL.
   - **MongoDB**: `prod` is strictly read-only; `test` allows CRUD while blocking empty `{}` filters on `updateMany`/`deleteMany`, `.drop()`, `system.*` collections, `$where`/`$function`/`$accumulator`/`$out`/`$merge`, `\u0024` escape smuggling, and prototype pollution keys.
   - **Redis**: Permanently blocks `KEYS`, `FLUSHDB`, `FLUSHALL`, `EVAL`, `EVALSHA`, `SCRIPT`, `CONFIG`, `SHUTDOWN`, `REPLICAOF`, `MODULE`, `DEBUG`, and `\r\n` command pipelining; caps `SCAN COUNT` to `1..200`.
   - **Filesystem (`fs`)**: Blocks credential theft (`~/.ssh/*`, `~/.aws/*`, `.env*`, `.npmrc`, `/etc/shadow`, private keys `*.pem`/`*.key`), Windows NTFS ADS/URL-encoded path traversal (`..`, `%2e`), local symlink escapes (`realpathSync`), and `.git/hooks` / `.aegis-mcp` self-tampering.
   - **Terminal (`shell`)**: Deobfuscates quoted/escaped shell verbs (`r\m`, `"cu""rl"`, `/bin/rm`), recursively inspects `sh -c` / `eval` / `python -c` inline payloads, and blocks `curl | sh` RCE, reverse shells (`/dev/tcp`), cloud metadata SSRF (`169.254.169.254`), `sudo` priv-esc, `rm -rf /`, and `git push --force`.
2. **Universal MCP Proxy, Tool-Poisoning Guard & Strict Unknown-Tool Guard (`aegis proxy`)**
   - **MCP Tool-Poisoning & Indirect Prompt-Injection Defense**: Scans downstream `tools/list` metadata and `tools/call` outputs in `O(n)` time to strip covert `<IMPORTANT>`/`<SYSTEM>` override directives, `ignore previous instructions`, credential-harvest prompts, and invisible Unicode Tag (`U+E0000..U+E007F`) / Bidi smuggling.
   - **Out-of-the-Box Community MCP Compatibility**: Pass `--default-env prod` (or `defaultEnv` in `aegis.yaml`) to wrap official servers (`@modelcontextprotocol/server-postgres`, `mcp-server-mysql`, `mongodb-mcp-server`, `@modelcontextprotocol/server-redis`) whose tool schemas omit `env`.
   - **Structured ORM / KV / Mongo Tool Inspection**: Deterministically synthesizes and evaluates structured 3rd-party arguments (e.g. `{ table: "users", action: "delete", id: 1 }`, Mongo `delete-many`, Redis `set`/`delete`) and supports `--strict-tools` (`unknownToolPolicy: "deny"`) to block arbitrary unmapped tools fail-closed.
   - **PII & Secret Redaction**: Scrubs `password`, `token`, `secret`, `api_key`, `phone`, `ssn`, `credit_card`, and DSN credentials across JSON, mixed text, and TSV tables before responses enter LLM context.
3. **Hot-Reload Policy-as-Code (`policy.example.yaml` / `.json`)**
   - Zero-dependency strict YAML parser (rejects `!tag` deserialization and `&`/`*` alias expansion) with ReDoS-safe regex validation and fail-safe `mtime` hot-reload.
4. **Cryptographic Single-Use Approvals & Hold-and-Resume Console (`aegis dashboard`)**
   - High-risk operations mint short-lived tickets (`apv_...`) bound to `SHA-256(env|protocol|statement)` with **Lark / Feishu** (`AEGIS_LARK_WEBHOOK` / `AEGIS_FEISHU_WEBHOOK`, optional HMAC signing via `AEGIS_LARK_SIGN_SECRET` / `AEGIS_FEISHU_SIGN_SECRET`), **Slack** (`AEGIS_SLACK_WEBHOOK`), and generic webhook (`AEGIS_WEBHOOK_URL`) alerts.
   - Dark-mode local Web Console (`127.0.0.1:17890`) hardened against DNS rebinding, CSRF, and Stored XSS; approve in browser to resume suspended agent tool calls seamlessly (`--hold-approvals`).
5. **Multi-Tenant Streamable HTTP Zero-Trust Gateway (`aegis gateway`)**
   - Centralizes database credentials on the gateway host (keep local workstations free of DB credentials or host Shell access to DB networks), with **self-healing downstream process supervision** (auto-respawns crashed MCP children), `Bearer` (`sha256:<hex>`) authentication, RBAC roles, and mutation rate-limit circuit breakers.
6. **O(1) Tamper-Evident Audit Ledger (`aegis audit --verify`)**
   - Constant-time `O(1)` tail-seek append & UI polling over cross-process locked JSONL (`~/.aegis-mcp/audit.jsonl`) linked via `prevHash -> entryHash` SHA-256 chains.

---

## 10-Second Zero-Install Onboarding (`npx`)

Ships with **prebuilt native Rust policy kernels** for **macOS (Apple Silicon & Intel)**, **Linux x64**, and **Windows x64**—no `git clone` and no local Rust toolchain required:

```bash
# 1. Zero-setup live cyber-range: watch the dark-mode console block 8 real red-team attacks in 10s
npx -y @syates-sys/aegis-mcp demo

# 2. Auto-discover & wrap local OpenAI Codex (~/.codex/config.toml), Cursor, Claude, & Cline configs (0600 atomic backup)
#    Automatically classifies localhost / SQLite / local workspace MCPs -> `dev` (zero friction, migrations allowed)
#    and remote RDS / Supabase / cloud / unverified hosts -> `prod` (`strict_read_only`)!
npx -y @syates-sys/aegis-mcp protect --dry-run
npx -y @syates-sys/aegis-mcp protect

# 3. Or generate a starter aegis.yaml + snippet & run native Rust daemon health check
npx -y @syates-sys/aegis-mcp init --preset postgres --env prod
npx -y @syates-sys/aegis-mcp doctor
```

### 1. Wrap Any MCP Server in One Line (OpenAI Codex / Claude Code / Cursor / Cline)

**OpenAI Codex CLI (`codex mcp add` or `~/.codex/config.toml`):**

```bash
codex mcp add postgres-prod-protected -- npx -y @syates-sys/aegis-mcp proxy --default-env prod --downstream-framing auto -- npx -y @modelcontextprotocol/server-postgres postgresql://readonly@localhost:5432/mydb
```

```toml
# ~/.codex/config.toml (also auto-protected by `npx -y @syates-sys/aegis-mcp protect`)
[mcp_servers.postgres-prod-protected]
command = "npx"
args = ["-y", "@syates-sys/aegis-mcp", "proxy", "--default-env", "prod", "--downstream-framing", "auto", "--", "npx", "-y", "@modelcontextprotocol/server-postgres", "postgresql://readonly@localhost:5432/mydb"]
```

**Cursor / Claude Code / Claude Desktop / Cline / Antigravity (`mcp.json`):**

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

### 2. CLI Reference (`npx` or global `npm i -g @syates-sys/aegis-mcp`)

```bash
# Deterministic policy evaluation (backed by native Rust kernel daemon)
npx -y @syates-sys/aegis-mcp eval --env prod --proto sql "DELETE FROM users WHERE id = 1"
npx -y @syates-sys/aegis-mcp eval --env test --proto sql "UPDATE users SET status = 1 WHERE id = 1"

# Launch local dark-mode Hold-and-Resume Security Console (127.0.0.1:17890)
npx -y @syates-sys/aegis-mcp dashboard --port 17890

# Manage cryptographic single-use approval tickets
npx -y @syates-sys/aegis-mcp approvals
npx -y @syates-sys/aegis-mcp approve apv_xxxxxxxxxxxx --by sean

# Send a live connectivity self-test to configured Lark/Feishu/Slack webhooks
npx -y @syates-sys/aegis-mcp test-webhook

# Verify SHA-256 hash-chained audit ledger integrity
npx -y @syates-sys/aegis-mcp audit --verify
```

### 3. Swapping in a Formally Verified Kernel (Verus / Rattle)

Point `AEGIS_KERNEL_BIN=/path/to/verified-kernel` to swap in any formally verified binary implementing the single-line JSON `stdin -> stdout` ABI:

```json
{"env":"prod","mode":"strict_read_only","protocol":"sql","statement":"SELECT 1"}
{"decision":"ALLOW","ruleId":"SQL_READ_ALLOW","reason":"Read query permitted","isMutation":false,"kernel":"verus-verified"}
```

---

## Glama MCP Directory & Online Inspector

Browse **AegisMCP**'s tool definitions, check its quality score on [Glama MCP Servers](https://glama.ai/mcp/servers/syates-sys/aegis-mcp), or test `firewall_evaluate`, `firewall_redact`, and `firewall_audit_tail` interactively online via [MCP Inspector](https://glama.ai/mcp/inspector).

---

## License

Licensed under [Apache-2.0](./LICENSE).
