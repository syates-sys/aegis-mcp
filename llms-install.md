# AegisMCP — One-Step Installation Guide for Cline & AI Coding Agents

AegisMCP ships prebuilt zero-dependency native Rust policy kernels for **macOS (Apple Silicon & Intel)**, **Linux x64**, and **Windows x64** via npm (`@syates-sys/aegis-mcp`). No `git clone`, no API keys, and no local Rust toolchain are required.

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
