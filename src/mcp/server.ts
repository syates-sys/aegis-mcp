import os from "node:os";
import path from "node:path";
import { AuditLedger } from "../audit/ledger.js";
import { evaluateWithKernel } from "../kernel/bridge.js";
import { PolicyStore } from "../policy/loader.js";
import type { FirewallProtocol } from "../policy/types.js";
import { redactValue } from "../security/redactor.js";
import { encodeJsonRpcFrame, JsonRpcStreamFramer } from "./framing.js";

const SERVER_VERSION = "0.1.0";

const TOOLS = [
  {
    name: "firewall_evaluate",
    description:
      "Deterministic zero-trust policy evaluation for SQL, MongoDB, and Redis statements. Returns ALLOW, DENY, or REQUIRE_APPROVAL with rule ID, read-after-write requirement, and tamper-evident audit hash.",
    inputSchema: {
      type: "object",
      properties: {
        env: { type: "string", description: "Target environment (e.g. 'prod' | 'test'). Required (fail-closed)." },
        protocol: { type: "string", enum: ["sql", "mongo", "redis"], description: "Target protocol." },
        statement: { type: "string", description: "Raw SQL, MongoDB, or Redis statement to evaluate." },
        db: { type: "string", description: "Optional database override." },
        actor: { type: "string", description: "Optional caller/agent identity for audit ledger." },
        role: { type: "string", description: "Optional RBAC role name." },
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

export function createFirewallRuntime(opts: { policyPath?: string; auditPath?: string; kernelBinPath?: string } = {}) {
  const policyStore = new PolicyStore(opts.policyPath);
  const auditPath = opts.auditPath || process.env.AEGIS_AUDIT_PATH || path.join(os.homedir(), ".aegis-mcp", "audit.jsonl");
  const ledger = new AuditLedger(auditPath);

  const handleToolCall = (name: string, args: Record<string, unknown>) => {
    const policy = policyStore.get();
    if (name === "firewall_evaluate") {
      const t0 = Date.now();
      const env = String(args.env ?? "");
      const protocol = String(args.protocol ?? "") as FirewallProtocol;
      const statement = String(args.statement ?? "");
      const db = args.db ? String(args.db) : undefined;
      const actor = args.actor ? String(args.actor) : undefined;
      const role = args.role ? String(args.role) : undefined;

      const decision = evaluateWithKernel({ env, protocol, statement, db, actor, role }, policy, opts.kernelBinPath);
      const audit = ledger.append({ actor, statement, result: decision, durationMs: Date.now() - t0 });
      return {
        isError: decision.decision === "DENY",
        text: JSON.stringify({ ...decision, auditSeq: audit.seq, auditHash: audit.entryHash }, null, 2),
      };
    }

    if (name === "firewall_redact") {
      const env = String(args.env ?? "").trim().toLowerCase();
      const envCfg = policy.environments[env];
      const fields = envCfg?.redactFields ?? ["password", "token", "secret", "api_key"];
      const redacted = redactValue(args.payload, fields);
      return { isError: false, text: JSON.stringify({ env, redactedFields: fields, result: redacted }, null, 2) };
    }

    if (name === "firewall_audit_tail") {
      const limit = Number(args.limit ?? 20);
      const integrity = ledger.verifyIntegrity();
      const entries = ledger.tail(Number.isFinite(limit) ? limit : 20);
      return { isError: !integrity.ok, text: JSON.stringify({ integrity, entries }, null, 2) };
    }

    throw new Error(`Unknown tool: ${name}`);
  };

  return { policyStore, ledger, handleToolCall };
}

export function startMcpStdioServer(opts: { policyPath?: string; auditPath?: string; kernelBinPath?: string } = {}): void {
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
      process.exit(0);
    }
  });

  const framer = new JsonRpcStreamFramer((line, useContentLength) => {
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
    if (req.method === "tools/call") {
      const name = String(req.params?.name || "");
      const args = (req.params?.arguments ?? {}) as Record<string, unknown>;
      try {
        const res = runtime.handleToolCall(name, args);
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
  });

  process.stdin.on("data", (chunk: Buffer) => framer.push(chunk));
  process.stdin.on("end", () => framer.end());
}

if (import.meta.url === `file://${process.argv[1]}`) {
  startMcpStdioServer();
}
