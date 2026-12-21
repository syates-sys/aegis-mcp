# AegisMCP — One-Step Installation Guide for OpenAI Codex, Cline, Claude Code & Cursor

AegisMCP ships prebuilt zero-dependency native Rust policy kernels for **macOS (Apple Silicon & Intel)**, **Linux x64**, and **Windows x64** via npm (`@syates-sys/aegis-mcp`). No `git clone`, no API keys, and no local Rust toolchain are required.

## Quick Auto-Protect (OpenAI Codex `~/.codex/config.toml`, Cursor, Claude, Cline)

Automatically inspects connection hosts to assign `dev` (zero-friction local development with schema migrations allowed on `localhost` / SQLite / local workspace) vs `prod` (`strict_read_only` on remote RDS / Supabase / cloud or unverified targets):

```bash
npx -y @syates-sys/aegis-mcp protect
```

Or add directly in **OpenAI Codex CLI**:

```bash
codex mcp add aegis-mcp -- npx -y @syates-sys/aegis-mcp mcp
```

## Option A: Standalone MCP Firewall Tools (`firewall_evaluate`, `firewall_redact`, `firewall_audit_tail`, `firewall_approvals_list`)

Add this entry to your MCP settings JSON (`cline_mcp_settings.json`, `.cursor/mcp.json`, or `claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "aegis-mcp": {
      "command": "npx",
      "args": ["-y", "@syates-sys/aegis-mcp", "mcp"]
    }
  }
}
```

## Option B: Transparent Wire-Level Proxy Wrapping an Existing Database MCP Server

To protect an existing PostgreSQL, MySQL, MongoDB, or Redis MCP server with deterministic zero-trust guardrails:

```bash
npx -y @syates-sys/aegis-mcp init --preset postgres --env prod
npx -y @syates-sys/aegis-mcp doctor
```
