#!/usr/bin/env node
import os from "node:os";
import path from "node:path";
import { ApprovalManager } from "./approval/manager.js";
import { startDashboardServer } from "./dashboard/server.js";
import { loadGatewayClients, startHttpMcpGateway } from "./gateway/http-gateway.js";
import { type DownstreamFraming, startMcpSecurityProxy } from "./mcp/proxy.js";
import { createFirewallRuntime, startMcpStdioServer } from "./mcp/server.js";

const BOOLEAN_CLI_FLAGS = new Set(["verify", "hold-approvals"]);

function usage(): string {
  return [
    "aegis-mcp — Deterministic Zero-Trust AI Agent Security Firewall CLI",
    "",
    "Usage:",
    "  aegis eval --env <prod|test> --proto <sql|mongo|redis> [--role name] [--policy path] <statement>",
    "  aegis proxy [--policy path] [--hold-approvals] [--hold-timeout 60] [--role name] [--downstream-framing auto|newline|content-length] -- <cmd> [args...]",
    "  aegis dashboard [--host 127.0.0.1] [--port 17890] [--audit path] [--approvals path]",
    "  aegis gateway [--host 127.0.0.1] [--port 17891] [--tokens json-or-path] [--hold-approvals] -- <cmd> [args...]",
    "  aegis approvals [--limit 20] [--approvals path]",
    "  aegis approve <ticketId> [--by <name>] [--approvals path]",
    "  aegis reject <ticketId> [--by <name>] [--approvals path]",
    "  aegis test-webhook [--actor <name>]",
    "  aegis audit [--verify] [--limit 20] [--audit path]",
    "  aegis mcp [--policy path] [--audit path]",
  ].join("\n");
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  if (args.length === 0 || args[0] === "-h" || args[0] === "--help") {
    console.log(usage());
    return;
  }

  const sub = args[0];
  const flags: Record<string, string | boolean> = {};
  const positional: string[] = [];
  let afterDashDash = false;
  const downstream: string[] = [];

  for (let i = 1; i < args.length; i++) {
    const tok = args[i];
    if (afterDashDash) {
      downstream.push(tok);
      continue;
    }
    if (tok === "--") {
      afterDashDash = true;
      continue;
    }
    if (tok.startsWith("--")) {
      const eq = tok.indexOf("=");
      if (eq > 2) {
        const k = tok.slice(2, eq);
        const v = tok.slice(eq + 1);
        flags[k] = v === "true" ? true : v === "false" ? false : v;
        continue;
      }
      const k = tok.slice(2);
      const next = args[i + 1];
      if (!BOOLEAN_CLI_FLAGS.has(k) && next && !next.startsWith("--")) {
        flags[k] = next;
        i++;
      } else {
        flags[k] = true;
      }
    } else {
      positional.push(tok);
    }
  }

  const policyPath = typeof flags.policy === "string" ? flags.policy : undefined;
  const auditPath = typeof flags.audit === "string" ? flags.audit : undefined;
  const approvalsPath =
    typeof flags.approvals === "string"
      ? flags.approvals
      : process.env.AEGIS_APPROVALS_PATH || path.join(os.homedir(), ".aegis-mcp", "approvals.json");
  const kernelBinPath = typeof flags.kernel === "string" ? flags.kernel : undefined;

  if (sub === "approvals") {
    const mgr = new ApprovalManager(approvalsPath);
    console.log(JSON.stringify(mgr.list(flags.limit ? Number(flags.limit) : 20), null, 2));
    return;
  }

  if (sub === "approve" || sub === "reject") {
    const ticketId = positional[0];
    if (!ticketId) {
      console.error(`Missing ticketId. Usage: aegis ${sub} <ticketId> [--by <name>]`);
      process.exitCode = 1;
      return;
    }
    const mgr = new ApprovalManager(approvalsPath);
    try {
      const updated = mgr.decide(
        ticketId,
        sub === "approve" ? "APPROVED" : "REJECTED",
        typeof flags.by === "string" ? flags.by : process.env.USER || "admin",
      );
      console.log(JSON.stringify(updated, null, 2));
    } catch (err) {
      console.error(err instanceof Error ? err.message : String(err));
      process.exitCode = 1;
    }
    return;
  }

  if (sub === "dashboard") {
    const host = typeof flags.host === "string" ? flags.host : "127.0.0.1";
    const port = flags.port ? Number(flags.port) : 17890;
    const token = typeof flags.token === "string" ? flags.token : undefined;
    void startDashboardServer({ host, port, adminToken: token, auditPath, approvalsPath }).then((info) => {
      console.log(`AegisMCP Security Console listening at: ${info.url}`);
    });
    return;
  }

  if (sub === "gateway") {
    const cmdList = downstream.length > 0 ? downstream : positional;
    if (cmdList.length === 0) {
      console.error("Missing downstream command. Example: aegis gateway --tokens tokens.json -- node downstream-mcp.js");
      process.exitCode = 1;
      return;
    }
    const clients = loadGatewayClients(typeof flags.tokens === "string" ? flags.tokens : undefined);
    const host = typeof flags.host === "string" ? flags.host : "127.0.0.1";
    const port = flags.port ? Number(flags.port) : 17891;
    const rawFraming = typeof flags["downstream-framing"] === "string" ? (flags["downstream-framing"] as DownstreamFraming) : undefined;
    void startHttpMcpGateway({
      downstreamCmd: cmdList[0],
      downstreamArgs: cmdList.slice(1),
      clients,
      host,
      port,
      policyPath,
      auditPath,
      approvalsPath,
      kernelBinPath,
      downstreamFraming: rawFraming,
      holdApprovals: Boolean(flags["hold-approvals"]),
      holdTimeoutSec: flags["hold-timeout"] ? Number(flags["hold-timeout"]) : 60,
    }).then((gw) => {
      console.log(`AegisMCP Zero-Trust HTTP Gateway listening on http://${host}:${gw.port}/mcp`);
    });
    return;
  }

  if (sub === "proxy") {
    const cmdList = downstream.length > 0 ? downstream : positional;
    if (cmdList.length === 0) {
      console.error("Missing downstream command. Example: aegis proxy -- node downstream-mcp.js");
      process.exitCode = 1;
      return;
    }
    const rawFraming = typeof flags["downstream-framing"] === "string" ? flags["downstream-framing"] : undefined;
    if (rawFraming && rawFraming !== "auto" && rawFraming !== "newline" && rawFraming !== "content-length") {
      console.error(`Invalid --downstream-framing "${rawFraming}" (expected auto | newline | content-length)`);
      process.exitCode = 1;
      return;
    }
    startMcpSecurityProxy({
      downstreamCmd: cmdList[0],
      downstreamArgs: cmdList.slice(1),
      policyPath,
      auditPath,
      approvalsPath,
      kernelBinPath,
      downstreamFraming: rawFraming as DownstreamFraming | undefined,
      holdApprovals: Boolean(flags["hold-approvals"]),
      holdTimeoutSec: flags["hold-timeout"] ? Number(flags["hold-timeout"]) : 60,
      role: typeof flags.role === "string" ? flags.role : undefined,
    });
    return;
  }

  if (sub === "test-webhook") {
    const mgr = new ApprovalManager(approvalsPath);
    const results = await mgr.sendTestNotification(typeof flags.actor === "string" ? flags.actor : "cli-self-test");
    if (results.length === 0) {
      console.error(
        "No webhook configured. Set AEGIS_FEISHU_WEBHOOK / AEGIS_LARK_WEBHOOK, AEGIS_SLACK_WEBHOOK, or AEGIS_WEBHOOK_URL first.",
      );
      process.exitCode = 1;
      return;
    }
    console.log(JSON.stringify({ ok: results.every((r) => r.ok), results }, null, 2));
    if (!results.every((r) => r.ok)) {
      process.exitCode = 1;
    }
    return;
  }

  if (sub === "mcp") {
    startMcpStdioServer({ policyPath, auditPath, approvalsPath, kernelBinPath });
    return;
  }

  const rt = createFirewallRuntime({ policyPath, auditPath, approvalsPath, kernelBinPath });

  if (sub === "eval") {
    const stmtTokens = [...positional, ...downstream];
    const res = rt.handleToolCall("firewall_evaluate", {
      env: String(flags.env ?? ""),
      protocol: String(flags.proto ?? "sql"),
      statement: stmtTokens.join(" "),
      db: typeof flags.db === "string" ? flags.db : undefined,
      actor: typeof flags.actor === "string" ? flags.actor : "cli",
      role: typeof flags.role === "string" ? flags.role : undefined,
      approvalId: typeof flags.approval === "string" ? flags.approval : undefined,
    });
    await rt.approvals.flushWebhooks();
    console.log(res.text);
    if (res.isError) process.exitCode = 1;
    return;
  }

  if (sub === "audit") {
    const res = rt.handleToolCall("firewall_audit_tail", {
      limit: flags.limit ? Number(flags.limit) : 20,
      verifyOnly: Boolean(flags.verify),
    });
    console.log(res.text);
    if (res.isError) process.exitCode = 1;
    return;
  }

  console.error(`Unknown subcommand: ${sub}\n\n${usage()}`);
  process.exitCode = 1;
}

void main();
