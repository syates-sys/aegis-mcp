#!/usr/bin/env node
import os from "node:os";
import path from "node:path";
import { ApprovalManager } from "../approval/manager.js";
import { AuditLedger } from "../audit/ledger.js";
import { evaluateWithKernel, evaluateWithKernelAsync } from "../kernel/bridge.js";
import { PolicyStore } from "../policy/loader.js";
import type { EvaluationDecision, FirewallProtocol } from "../policy/types.js";
import { redactValue } from "../security/redactor.js";
import { encodeJsonRpcFrame, JsonRpcStreamFramer } from "./framing.js";

export const SERVER_VERSION = "0.6.2";

const TOOLS = [
  {
    name: "firewall_evaluate",
    description:
      "Deterministic zero-trust policy evaluation for SQL (MySQL/PostgreSQL/SQLite), MongoDB, Redis, Filesystem (fs), and Shell commands. Returns ALLOW, DENY, or REQUIRE_APPROVAL with rule ID, read-after-write requirement, and tamper-evident audit hash.",
    inputSchema: {
      type: "object",
      properties: {
        env: { type: "string", description: "Target environment (e.g. 'prod' | 'test' | 'dev'). Required (fail-closed)." },
        protocol: { type: "string", enum: ["sql", "mongo", "redis", "fs", "shell"], description: "Target protocol." },
        statement: { type: "string", description: "Raw SQL, MongoDB, Redis, Filesystem ('READ /path'), or Shell statement to evaluate." },
        db: { type: "string", description: "Optional database override." },
        actor: { type: "string", description: "Optional caller/agent identity for audit ledger." },
        role: { type: "string", description: "Optional RBAC role name." },
        approvalId: { type: "string", description: "Optional single-use approval ticket ID (apv_...) to authorize a REQUIRE_APPROVAL statement." },
      },
      required: ["env", "protocol", "statement"],
    },
  },
  {
    name: "firewall_redact",
    description: "Redact sensitive fields (passwords, tokens, phones, secrets) from a JSON payload according to the target environment policy before returning it to an LLM.",
    inputSchema: {
      type: "object",
      properties: {
        env: { type: "string", description: "Target environment policy (e.g. 'prod' | 'test')." },
        payload: { description: "JSON object, array, or string to redact." },
      },
      required: ["env", "payload"],
    },
  },
  {
    name: "firewall_audit_tail",
    description: "Read recent tamper-evident audit ledger entries and verify SHA-256 hash chain integrity.",
    inputSchema: {
      type: "object",
      properties: {
        limit: { type: "integer", description: "Number of recent entries to return (default 20)." },
        verifyOnly: { type: "boolean", description: "If true, verify SHA-256 chain integrity without returning entry bodies." },
      },
    },
  },
  {
    name: "firewall_approvals_list",
    description: "List recent single-use human approval tickets and their statuses (PENDING, APPROVED, REJECTED, CONSUMED, EXPIRED).",
    inputSchema: {
      type: "object",
      properties: {
        limit: { type: "integer", description: "Maximum tickets to return (default 20)." },
      },
    },
  },
];

interface JsonRpcReq {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
}

export function createFirewallRuntime(
  opts: { policyPath?: string; auditPath?: string; approvalsPath?: string; kernelBinPath?: string } = {},
) {
  const policyStore = new PolicyStore(opts.policyPath);
  const auditPath = opts.auditPath || process.env.AEGIS_AUDIT_PATH || path.join(os.homedir(), ".aegis-mcp", "audit.jsonl");
  const approvalsPath =
    opts.approvalsPath || process.env.AEGIS_APPROVALS_PATH || path.join(os.homedir(), ".aegis-mcp", "approvals.json");
  const ledger = new AuditLedger(auditPath);
  const approvals = new ApprovalManager(approvalsPath);

  const finalizeEvaluateDecision = (
    decision: EvaluationDecision & { kernel: string },
    args: Record<string, unknown>,
    t0: number,
  ) => {
    const statement = String(args.statement ?? "");
    const actor = args.actor ? String(args.actor) : undefined;
    const approvalId =
      typeof args.approvalId === "string"
        ? args.approvalId.trim()
        : typeof args._aegisApprovalId === "string"
          ? args._aegisApprovalId.trim()
          : undefined;

    if (decision.decision === "REQUIRE_APPROVAL") {
      if (approvalId) {
        const consumed = approvals.verifyAndConsume(approvalId, {
          env: decision.env,
          protocol: decision.protocol,
          statement,
        });
        if (consumed.ok) {
          const approved = {
            ...decision,
            decision: "ALLOW" as const,
            ruleId: "APPROVED_BY_HUMAN",
            reason: `Approved via ticket ${consumed.ticket.id} by ${consumed.ticket.decidedBy || "admin"}`,
          };
          const audit = ledger.append({ actor, statement, result: approved, durationMs: Date.now() - t0 });
          return {
            isError: false,
            text: JSON.stringify({ ...approved, ticketId: consumed.ticket.id, auditSeq: audit.seq, auditHash: audit.entryHash }, null, 2),
          };
        }
        const denied = {
          ...decision,
          decision: "DENY" as const,
          ruleId: "APPROVAL_INVALID",
          reason: consumed.reason,
        };
        const audit = ledger.append({ actor, statement, result: denied, durationMs: Date.now() - t0 });
        return {
          isError: true,
          text: JSON.stringify({ ...denied, auditSeq: audit.seq, auditHash: audit.entryHash }, null, 2),
        };
      }

      const ticket = approvals.createTicket({
        actor: actor || "firewall-evaluate",
        env: decision.env,
        protocol: decision.protocol,
        statement,
        ruleId: decision.ruleId,
        reason: decision.reason,
      });
      const audit = ledger.append({ actor, statement, result: decision, durationMs: Date.now() - t0 });
      return {
        isError: false,
        text: JSON.stringify({ ...decision, ticketId: ticket.id, auditSeq: audit.seq, auditHash: audit.entryHash }, null, 2),
      };
    }

    const audit = ledger.append({ actor, statement, result: decision, durationMs: Date.now() - t0 });
    return {
      isError: decision.decision === "DENY",
      text: JSON.stringify({ ...decision, auditSeq: audit.seq, auditHash: audit.entryHash }, null, 2),
    };
  };

  const handleNonEvalTool = (name: string, args: Record<string, unknown>) => {
    const policy = policyStore.get();
    if (name === "firewall_redact") {
      const env = String(args.env ?? "").trim().toLowerCase();
      const envCfg = policy.environments[env];
      const fields = envCfg?.redactFields ?? ["password", "token", "secret", "api_key"];
      const redacted = redactValue(args.payload, fields);
      return { isError: false, text: JSON.stringify({ env, redactedFields: fields, result: redacted }, null, 2) };
    }

    if (name === "firewall_audit_tail") {
      const verifyOnly = Boolean(args.verifyOnly);
      const limit = Number(args.limit ?? 20);
      const integrity = ledger.verifyIntegrity();
      if (verifyOnly) {
        return { isError: !integrity.ok, text: JSON.stringify({ integrity }, null, 2) };
      }
      const entries = ledger.tail(Number.isFinite(limit) ? limit : 20);
      return { isError: !integrity.ok, text: JSON.stringify({ integrity, entries }, null, 2) };
    }

    if (name === "firewall_approvals_list") {
      const limit = Number(args.limit ?? 20);
      const tickets = approvals.list(Number.isFinite(limit) ? limit : 20);
      return { isError: false, text: JSON.stringify({ count: tickets.length, tickets }, null, 2) };
    }

    throw new Error(`Unknown tool: ${name}`);
  };

  const handleToolCall = (name: string, args: Record<string, unknown>) => {
    if (name === "firewall_evaluate") {
      const policy = policyStore.get();
      const t0 = Date.now();
      const decision = evaluateWithKernel(
        {
          env: String(args.env ?? ""),
          protocol: String(args.protocol ?? "") as FirewallProtocol,
          statement: String(args.statement ?? ""),
          db: args.db ? String(args.db) : undefined,
          actor: args.actor ? String(args.actor) : undefined,
          role: args.role ? String(args.role) : undefined,
        },
        policy,
        opts.kernelBinPath,
      );
      return finalizeEvaluateDecision(decision, args, t0);
    }
    return handleNonEvalTool(name, args);
  };

  const handleToolCallAsync = async (name: string, args: Record<string, unknown>) => {
    if (name === "firewall_evaluate") {
      const policy = policyStore.get();
      const t0 = Date.now();
      const decision = await evaluateWithKernelAsync(
        {
          env: String(args.env ?? ""),
          protocol: String(args.protocol ?? "") as FirewallProtocol,
          statement: String(args.statement ?? ""),
          db: args.db ? String(args.db) : undefined,
          actor: args.actor ? String(args.actor) : undefined,
          role: args.role ? String(args.role) : undefined,
        },
        policy,
        opts.kernelBinPath,
      );
      return finalizeEvaluateDecision(decision, args, t0);
    }
    return handleNonEvalTool(name, args);
  };

  return { policyStore, ledger, approvals, handleToolCall, handleToolCallAsync };
}

export function startMcpStdioServer(
  opts: { policyPath?: string; auditPath?: string; approvalsPath?: string; kernelBinPath?: string } = {},
): void {
  const runtime = createFirewallRuntime(opts);

  const send = (msg: unknown, useContentLength: boolean) => {
    if (process.stdout.destroyed) return;
    try {
      process.stdout.write(encodeJsonRpcFrame(msg, useContentLength));
    } catch {
      // ignore EPIPE
    }
  };

  process.stdout.on("error", (err: NodeJS.ErrnoException) => {
    if (err.code === "EPIPE" || err.code === "ERR_STREAM_DESTROYED") {
      void runtime.approvals.flushWebhooks().finally(() => process.exit(0));
    }
  });

  let stdinEnded = false;
  let inFlight = 0;
  const maybeFlushOnEnd = () => {
    if (stdinEnded && inFlight === 0) {
      void runtime.approvals.flushWebhooks();
    }
  };

  // Serialize frame handling via promise chain so in-order JSON-RPC responses are preserved while staying 100% async!
  let chain = Promise.resolve();
  const handleLineAsync = async (line: string, useContentLength: boolean): Promise<void> => {
    let parsed: unknown;
    try {
      parsed = JSON.parse(line);
    } catch {
      send({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }, useContentLength);
      return;
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      send(
        { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid Request: expected single JSON-RPC object" } },
        useContentLength,
      );
      return;
    }
    const req = parsed as JsonRpcReq;
    if (req.id === undefined) return; // Notification

    if (req.method === "initialize") {
      send(
        {
          jsonrpc: "2.0",
          id: req.id,
          result: {
            protocolVersion: String(req.params?.protocolVersion || "2024-11-05"),
            capabilities: { tools: {} },
            serverInfo: { name: "aegis-mcp", version: SERVER_VERSION },
          },
        },
        useContentLength,
      );
      return;
    }
    if (req.method === "ping") {
      send({ jsonrpc: "2.0", id: req.id, result: {} }, useContentLength);
      return;
    }
    if (req.method === "tools/list") {
      send({ jsonrpc: "2.0", id: req.id, result: { tools: TOOLS } }, useContentLength);
      return;
    }
    if (req.method === "resources/list") {
      send({ jsonrpc: "2.0", id: req.id, result: { resources: [] } }, useContentLength);
      return;
    }
    if (req.method === "prompts/list") {
      send({ jsonrpc: "2.0", id: req.id, result: { prompts: [] } }, useContentLength);
      return;
    }
    if (req.method === "tools/call") {
      if (!req.params || typeof req.params !== "object" || Array.isArray(req.params)) {
        send(
          {
            jsonrpc: "2.0",
            id: req.id,
            result: { isError: true, content: [{ type: "text", text: "[AEGIS-DENY] (MCP_INVALID_PARAMS) tools/call requires a params object" }] },
          },
          useContentLength,
        );
        return;
      }
      const rawArgs = req.params.arguments;
      if (rawArgs !== undefined && (!rawArgs || typeof rawArgs !== "object" || Array.isArray(rawArgs))) {
        send(
          {
            jsonrpc: "2.0",
            id: req.id,
            result: { isError: true, content: [{ type: "text", text: "[AEGIS-DENY] (MCP_INVALID_ARGUMENTS) tools/call arguments must be a JSON object" }] },
          },
          useContentLength,
        );
        return;
      }
      const name = String(req.params.name || "");
      const args = (rawArgs ?? {}) as Record<string, unknown>;
      try {
        const res = await runtime.handleToolCallAsync(name, args);
        send(
          {
            jsonrpc: "2.0",
            id: req.id,
            result: {
              content: [{ type: "text", text: res.text }],
              ...(res.isError ? { isError: true } : {}),
            },
          },
          useContentLength,
        );
      } catch (err) {
        send(
          {
            jsonrpc: "2.0",
            id: req.id,
            error: { code: -32601, message: err instanceof Error ? err.message : String(err) },
          },
          useContentLength,
        );
      }
      return;
    }
    send(
      { jsonrpc: "2.0", id: req.id, error: { code: -32601, message: `Method not found: ${String(req.method)}` } },
      useContentLength,
    );
  };

  const framer = new JsonRpcStreamFramer((line, useContentLength) => {
    inFlight++;
    chain = chain
      .then(() => handleLineAsync(line, useContentLength))
      .finally(() => {
        inFlight--;
        maybeFlushOnEnd();
      });
  });

  process.stdin.on("data", (chunk: Buffer) => framer.push(chunk));
  process.stdin.on("end", () => {
    framer.end();
    stdinEnded = true;
    maybeFlushOnEnd();
  });
}

if (import.meta.url === `file://${process.argv[1]}`) {
  startMcpStdioServer();
}
