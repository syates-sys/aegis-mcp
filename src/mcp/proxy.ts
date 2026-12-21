import { spawn } from "node:child_process";
import os from "node:os";
import path from "node:path";
import { ApprovalManager } from "../approval/manager.js";
import { AuditLedger } from "../audit/ledger.js";
import { evaluateWithKernel } from "../kernel/bridge.js";
import { PolicyStore } from "../policy/loader.js";
import type { FirewallProtocol } from "../policy/types.js";
import { redactStructuredText } from "../security/redactor.js";
import { encodeJsonRpcFrame, JsonRpcStreamFramer } from "./framing.js";

export type DownstreamFraming = "auto" | "newline" | "content-length";

interface JsonRpcMessage {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
  result?: Record<string, unknown>;
  error?: Record<string, unknown>;
}

interface ExtractedCheckItem {
  env: string;
  protocol: FirewallProtocol;
  statement: string;
  db?: string;
}

type ExtractionOutcome =
  | { ok: true; items: ExtractedCheckItem[]; touchedEnvs: string[] }
  | { ok: false; ruleId: string; reason: string };

function isExplicitMetadataOnlyCall(args: Record<string, unknown>): boolean {
  const engine = String(args.engine ?? "").trim().toLowerCase();
  const source = String(args.source ?? "").trim().toLowerCase();
  if (engine === "schema" || engine === "slowlog") return true;
  if (args.warm === true || args.tables !== undefined || args.collections !== undefined) return true;
  if (source === "sls" || source === "test_log") return true;
  return false;
}

function inferSingleItem(args: Record<string, unknown>): ExtractedCheckItem | null {
  const source = String(args.source ?? "").trim().toLowerCase();
  const rawCmd = args.command ?? args.cmd;
  if (source === "test_redis" || rawCmd !== undefined) {
    const cmd = Array.isArray(rawCmd) ? rawCmd.join(" ") : String(rawCmd ?? args.query ?? "");
    if (!cmd.trim()) return null;
    return {
      env: String(args.env ?? (source === "test_redis" ? "test" : "")),
      protocol: "redis",
      statement: cmd,
      db: args.db ? String(args.db) : undefined,
    };
  }
  const rawQuery = String(args.query ?? args.sql ?? args.statement ?? args.q ?? args.script ?? args.code ?? "").trim();
  if (!rawQuery) return null;
  const engine = String(args.engine ?? "").trim().toLowerCase();
  const isMongo = engine === "mongo" || /^(?:show\s+collections\b|db\s*[.[])/i.test(rawQuery);
  return {
    env: String(args.env ?? ""),
    protocol: isMongo ? "mongo" : "sql",
    statement: rawQuery,
    db: args.db ? String(args.db) : undefined,
  };
}

/**
 * Zero-Trust statement extraction:
 * - Inspects BOTH top-level statement keys AND every entry in `queries: [...]` (prevents hybrid `{ query: "DELETE ...", queries: ["dummy"] }` bypass!).
 * - Fails CLOSED if `queries` is present but empty, contains non-objects, or contains unparseable entries without explicit metadata flags.
 */
function extractCheckItems(args: Record<string, unknown>): ExtractionOutcome {
  const items: ExtractedCheckItem[] = [];
  const touchedEnvs = new Set<string>();
  if (typeof args.env === "string" && args.env.trim()) {
    touchedEnvs.add(args.env.trim().toLowerCase());
  }

  // Always check top-level statement even if `queries` is ALSO supplied!
  const topSingle = inferSingleItem(args);
  if (topSingle) {
    items.push(topSingle);
    if (topSingle.env.trim()) touchedEnvs.add(topSingle.env.trim().toLowerCase());
  }

  if (args.queries !== undefined) {
    if (!Array.isArray(args.queries) || args.queries.length === 0) {
      return {
        ok: false,
        ruleId: "PROXY_MALFORMED_BATCH",
        reason: '"queries" parameter must be a non-empty array of query objects (fail-closed)',
      };
    }
    const inherited: Record<string, unknown> = {};
    for (const k of ["env", "source", "engine", "db"]) {
      if (args[k] !== undefined) inherited[k] = args[k];
    }
    for (let i = 0; i < args.queries.length; i++) {
      const q = args.queries[i];
      if (!q || typeof q !== "object" || Array.isArray(q)) {
        return {
          ok: false,
          ruleId: "PROXY_MALFORMED_BATCH_ITEM",
          reason: `queries[${i}] must be a JSON object (fail-closed)`,
        };
      }
      const merged = { ...inherited, ...(q as Record<string, unknown>) };
      if (typeof merged.env === "string" && merged.env.trim()) {
        touchedEnvs.add(merged.env.trim().toLowerCase());
      }
      const one = inferSingleItem(merged);
      if (one) {
        items.push(one);
        if (one.env.trim()) touchedEnvs.add(one.env.trim().toLowerCase());
      } else if (!isExplicitMetadataOnlyCall(merged)) {
        return {
          ok: false,
          ruleId: "PROXY_UNRECOGNIZED_BATCH_ITEM",
          reason: `queries[${i}] contains no recognizable statement or metadata mode (fail-closed)`,
        };
      }
    }
  }

  return { ok: true, items, touchedEnvs: Array.from(touchedEnvs) };
}

/**
 * Transparent MCP Security Proxy (supports both newline JSON-RPC and Content-Length framing).
 * Wraps any downstream stdio MCP server:
 *   Agent <-> [AegisMCP Proxy + Rust/Rattle Kernel + Approval Engine] <-> Downstream MCP Server
 */
export function startMcpSecurityProxy(opts: {
  downstreamCmd: string;
  downstreamArgs: string[];
  policyPath?: string;
  auditPath?: string;
  approvalsPath?: string;
  kernelBinPath?: string;
  downstreamFraming?: DownstreamFraming;
  holdApprovals?: boolean;
  holdTimeoutSec?: number;
  role?: string;
}): void {
  const policyStore = new PolicyStore(opts.policyPath);
  const baseDir = path.join(os.homedir(), ".aegis-mcp");
  const auditPath = opts.auditPath || process.env.AEGIS_AUDIT_PATH || path.join(baseDir, "audit.jsonl");
  const approvalsPath = opts.approvalsPath || process.env.AEGIS_APPROVALS_PATH || path.join(baseDir, "approvals.json");
  const framingMode: DownstreamFraming =
    opts.downstreamFraming ||
    ((process.env.AEGIS_DOWNSTREAM_FRAMING as DownstreamFraming | undefined) ?? "newline");
  const ledger = new AuditLedger(auditPath);
  const approvals = new ApprovalManager(approvalsPath);

  const child = spawn(opts.downstreamCmd, opts.downstreamArgs, {
    stdio: ["pipe", "pipe", "inherit"],
    env: process.env,
  });

  const MAX_PENDING = 2048;
  const DEFAULT_REDACT_FIELDS = ["password", "passwd", "token", "secret", "api_key", "phone", "mobile", "ssn", "credit_card"];
  const pendingMeta = new Map<string, { envs: string[]; requireReadAfterWrite: boolean; useContentLength: boolean }>();
  const trackPending = (key: string, meta: { envs: string[]; requireReadAfterWrite: boolean; useContentLength: boolean }) => {
    if (pendingMeta.size >= MAX_PENDING) {
      const oldest = pendingMeta.keys().next().value;
      if (oldest !== undefined) pendingMeta.delete(oldest);
    }
    pendingMeta.set(key, meta);
  };

  let shuttingDown = false;
  const gracefulShutdown = (exitCode = 0) => {
    if (shuttingDown) return;
    shuttingDown = true;
    try {
      child.stdin.end();
    } catch {
      // ignore
    }
      if (child.exitCode === null && !child.killed) {
        try {
          child.kill("SIGTERM");
        } catch {
          // ignore
        }
        const killTimer = setTimeout(() => {
          if (child.exitCode === null) {
            try {
              child.kill("SIGKILL");
            } catch {
              // ignore
            }
          }
          void approvals.flushWebhooks().finally(() => process.exit(exitCode));
        }, 1500);
        killTimer.unref();
      } else {
        void approvals.flushWebhooks().finally(() => process.exit(exitCode));
      }
  };

  process.on("SIGINT", () => gracefulShutdown(0));
  process.on("SIGTERM", () => gracefulShutdown(0));

  const sendToAgent = (msg: unknown, useContentLength: boolean) => {
    if (process.stdout.destroyed) return;
    try {
      process.stdout.write(encodeJsonRpcFrame(msg, useContentLength));
    } catch {
      // ignore EPIPE
    }
  };

  const sendToDownstream = (msg: unknown, agentUsedCL: boolean) => {
    if (child.stdin.destroyed) return;
    const downstreamCL =
      framingMode === "content-length" ? true : framingMode === "auto" ? agentUsedCL : false;
    try {
      child.stdin.write(encodeJsonRpcFrame(msg, downstreamCL));
    } catch {
      // ignore EPIPE on child close
    }
  };

  process.stdout.on("error", (err: NodeJS.ErrnoException) => {
    if (err.code === "EPIPE" || err.code === "ERR_STREAM_DESTROYED") {
      gracefulShutdown(0);
    }
  });

  child.on("error", (err) => {
    process.stderr.write(`[aegis-proxy] Downstream spawn error: ${err.message}\n`);
    process.exit(1);
  });

  // Downstream -> Agent (redact sensitive output before returning to LLM)
  const childFramer = new JsonRpcStreamFramer((rawJson, childUsedCL) => {
    try {
      const resp = JSON.parse(rawJson) as JsonRpcMessage;
      const key = resp.id !== undefined && resp.id !== null ? String(resp.id) : "";
      const meta = key ? pendingMeta.get(key) : undefined;
      const outCL = meta ? meta.useContentLength : agentFramer.prefersContentLength || childUsedCL;
      if (meta) {
        pendingMeta.delete(key);
        const policy = policyStore.get();
        // Union redactFields across ALL environments touched by the call/batch (never weaken prod redaction!)
        const unionFields = new Set<string>();
        if (meta.envs.length === 0) {
          for (const f of DEFAULT_REDACT_FIELDS) unionFields.add(f);
        } else {
          for (const e of meta.envs) {
            const fields = policy.environments[e]?.redactFields ?? DEFAULT_REDACT_FIELDS;
            for (const f of fields) unionFields.add(f);
          }
        }
        const redactFields = Array.from(unionFields);
        if (resp.result && Array.isArray(resp.result.content)) {
          resp.result.content = (resp.result.content as Array<{ type?: string; text?: string }>).map((item) => {
            if (item.type !== "text" || typeof item.text !== "string") return item;
            let safeText = redactStructuredText(item.text, redactFields);
            if (meta.requireReadAfterWrite && !safeText.includes("[VERIFY-REQUIRED]")) {
              safeText += "\n[VERIFY-REQUIRED] Run a follow-up read query to verify the modified data matches expectations.";
            }
            return { ...item, text: safeText };
          });
        }
      }
      sendToAgent(resp, outCL);
    } catch {
      process.stdout.write(`${rawJson}\n`);
    }
  });

  child.stdout.on("data", (chunk: Buffer) => childFramer.push(chunk));
  child.stdout.on("end", () => childFramer.end());
  // Use "close" (not "exit") so all buffered child.stdout responses AND outbound webhooks are flushed before exiting
  child.on("close", (code) => {
    void approvals.flushWebhooks().finally(() => {
      process.exit(code ?? 0);
    });
  });

  let inFlightAsync = 0;
  let stdinEnded = false;
  const maybeCloseChildStdin = () => {
    if (stdinEnded && inFlightAsync === 0 && !child.stdin.destroyed) {
      child.stdin.end();
    }
  };

  // Agent -> Proxy -> Downstream
  const handleParsedMessage = async (rawJson: string, useContentLength: boolean): Promise<void> => {
    let parsed: unknown;
    try {
      parsed = JSON.parse(rawJson);
    } catch {
      sendToAgent({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }, useContentLength);
      return;
    }

    // Fail-closed on JSON-RPC batch arrays to prevent hiding tools/call inside an unchecked array
    if (Array.isArray(parsed)) {
      sendToAgent(
        {
          jsonrpc: "2.0",
          id: null,
          error: {
            code: -32600,
            message: "[AEGIS-DENY] JSON-RPC batch arrays are blocked by AegisMCP proxy; send individual requests",
          },
        },
        useContentLength,
      );
      return;
    }

    if (!parsed || typeof parsed !== "object") {
      sendToAgent({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid JSON-RPC request" } }, useContentLength);
      return;
    }

    const msg = parsed as JsonRpcMessage;

    if (msg.method === "tools/call") {
      if (!msg.params || typeof msg.params !== "object" || Array.isArray(msg.params)) {
        sendToAgent(
          {
            jsonrpc: "2.0",
            id: msg.id ?? null,
            result: { isError: true, content: [{ type: "text", text: "[AEGIS-DENY] (MCP_INVALID_PARAMS) tools/call requires a params object" }] },
          },
          useContentLength,
        );
        return;
      }
      if (msg.id === undefined || msg.id === null) {
        sendToAgent(
          {
            jsonrpc: "2.0",
            id: null,
            result: { isError: true, content: [{ type: "text", text: "[AEGIS-DENY] (MCP_MISSING_ID) tools/call cannot be sent as an id-less notification" }] },
          },
          useContentLength,
        );
        return;
      }
      const rawArgs = msg.params.arguments;
      if (rawArgs !== undefined && (!rawArgs || typeof rawArgs !== "object" || Array.isArray(rawArgs))) {
        sendToAgent(
          {
            jsonrpc: "2.0",
            id: msg.id,
            result: { isError: true, content: [{ type: "text", text: "[AEGIS-DENY] (MCP_INVALID_ARGUMENTS) tools/call arguments must be a JSON object" }] },
          },
          useContentLength,
        );
        return;
      }
      const policy = policyStore.get();
      const args = { ...((rawArgs ?? {}) as Record<string, unknown>) };
      const approvalId = typeof args._aegisApprovalId === "string" ? args._aegisApprovalId.trim() : undefined;
      if ("_aegisApprovalId" in args) {
        delete args._aegisApprovalId;
      }

      const extraction = extractCheckItems(args);
      if (!extraction.ok) {
        sendToAgent(
          {
            jsonrpc: "2.0",
            id: msg.id ?? null,
            result: {
              isError: true,
              content: [{ type: "text", text: `[AEGIS-DENY] (${extraction.ruleId}) ${extraction.reason}` }],
            },
          },
          useContentLength,
        );
        return;
      }

      const { items, touchedEnvs } = extraction;
      if (items.length > 0) {
        const actor = `mcp-proxy:${String(msg.params.name ?? "tool")}`;
        let anyRequireRaw = false;
        const evaluatedEnvs = new Set<string>(touchedEnvs);
        let usedApprovalStrip = false;

        for (const extracted of items) {
          const t0 = Date.now();
          const decision = evaluateWithKernel(
            {
              env: extracted.env,
              protocol: extracted.protocol,
              statement: extracted.statement,
              db: extracted.db,
              actor,
              role: opts.role,
            },
            policy,
            opts.kernelBinPath,
          );
          if (decision.env) evaluatedEnvs.add(decision.env);
          if (decision.requireReadAfterWrite) anyRequireRaw = true;

          if (decision.decision === "REQUIRE_APPROVAL") {
            if (approvalId && items.length === 1) {
              const consumed = approvals.verifyAndConsume(approvalId, {
                env: decision.env,
                protocol: decision.protocol,
                statement: extracted.statement,
              });
              if (consumed.ok) {
                const approvedDecision = {
                  ...decision,
                  decision: "ALLOW" as const,
                  ruleId: "APPROVED_BY_HUMAN",
                  reason: `Approved via ticket ${consumed.ticket.id} by ${consumed.ticket.decidedBy || "admin"}`,
                };
                ledger.append({ actor, statement: extracted.statement, result: approvedDecision, durationMs: Date.now() - t0 });
                usedApprovalStrip = true;
                continue;
              }
              const deniedDecision = {
                ...decision,
                decision: "DENY" as const,
                ruleId: "APPROVAL_INVALID",
                reason: consumed.reason,
              };
              const audit = ledger.append({ actor, statement: extracted.statement, result: deniedDecision, durationMs: Date.now() - t0 });
              sendToAgent(
                {
                  jsonrpc: "2.0",
                  id: msg.id ?? null,
                  result: {
                    isError: true,
                    content: [
                      {
                        type: "text",
                        text: `[AEGIS-DENY] (${deniedDecision.ruleId}, auditSeq=${audit.seq}) ${deniedDecision.reason}`,
                      },
                    ],
                  },
                },
                useContentLength,
              );
              return;
            }

            const ticket = approvals.createTicket({
              actor,
              env: decision.env,
              protocol: decision.protocol,
              statement: extracted.statement,
              ruleId: decision.ruleId,
              reason: decision.reason,
            });
            const audit = ledger.append({ actor, statement: extracted.statement, result: decision, durationMs: Date.now() - t0 });

            // Optional Hold-and-Resume mode: suspend request asynchronously until approved/rejected in Web Console or CLI
            if (opts.holdApprovals && items.length === 1) {
              const waited = await approvals.waitForDecision(
                ticket.id,
                { env: decision.env, protocol: decision.protocol, statement: extracted.statement },
                (opts.holdTimeoutSec ?? 60) * 1000,
              );
              if (waited.approved) {
                ledger.append({
                  actor,
                  statement: extracted.statement,
                  result: {
                    ...decision,
                    decision: "ALLOW",
                    ruleId: "APPROVED_BY_HUMAN",
                    reason: `Hold-and-Resume approved via ${ticket.id} by ${waited.ticket.decidedBy || "admin"}`,
                  },
                  durationMs: Date.now() - t0,
                });
                usedApprovalStrip = true;
                continue;
              }
              sendToAgent(
                {
                  jsonrpc: "2.0",
                  id: msg.id ?? null,
                  result: {
                    isError: true,
                    content: [{ type: "text", text: `[AEGIS-DENY] (APPROVAL_DENIED_OR_TIMEOUT) ${waited.reason}` }],
                  },
                },
                useContentLength,
              );
              return;
            }

            sendToAgent(
              {
                jsonrpc: "2.0",
                id: msg.id ?? null,
                result: {
                  isError: true,
                  content: [
                    {
                      type: "text",
                      text: `[AEGIS-REQUIRE_APPROVAL] ticket=${ticket.id} (${decision.ruleId}, kernel=${decision.kernel}, auditSeq=${audit.seq}) ${decision.reason}\nApprove via: aegis approve ${ticket.id} --by <approver>\nThen retry the exact same single call with _aegisApprovalId="${ticket.id}".`,
                    },
                  ],
                },
              },
              useContentLength,
            );
            await approvals.flushWebhooks();
            return;
          }

          const audit = ledger.append({ actor, statement: extracted.statement, result: decision, durationMs: Date.now() - t0 });

          if (decision.decision === "DENY") {
            sendToAgent(
              {
                jsonrpc: "2.0",
                id: msg.id ?? null,
                result: {
                  isError: true,
                  content: [
                    {
                      type: "text",
                      text: `[AEGIS-DENY] (${decision.ruleId}, kernel=${decision.kernel}, auditSeq=${audit.seq}) ${decision.reason}`,
                    },
                  ],
                },
              },
              useContentLength,
            );
            return;
          }
        }

        if (msg.id !== undefined && msg.id !== null) {
          trackPending(String(msg.id), {
            envs: Array.from(evaluatedEnvs),
            requireReadAfterWrite: anyRequireRaw,
            useContentLength,
          });
        }

        if (usedApprovalStrip || approvalId !== undefined) {
          const sanitizedMsg: JsonRpcMessage = {
            ...msg,
            params: { ...msg.params, arguments: args },
          };
          sendToDownstream(sanitizedMsg, useContentLength);
          return;
        }
      } else if (msg.id !== undefined && msg.id !== null) {
        if (opts.role && touchedEnvs.length > 0) {
          const roleCfg = policy.roles?.[opts.role];
          const allowed = (roleCfg?.allowedEnvs ?? []).map((e) => e.trim().toLowerCase());
          for (const e of touchedEnvs) {
            if (!roleCfg || (!allowed.includes(e) && !allowed.includes("*"))) {
              sendToAgent(
                {
                  jsonrpc: "2.0",
                  id: msg.id ?? null,
                  result: {
                    isError: true,
                    content: [{ type: "text", text: `[AEGIS-DENY] (RBAC_ENV_FORBIDDEN) Role "${opts.role}" cannot access env="${e}"` }],
                  },
                },
                useContentLength,
              );
              return;
            }
          }
        }
        trackPending(String(msg.id), {
          envs: touchedEnvs,
          requireReadAfterWrite: false,
          useContentLength,
        });
      }
    }

    sendToDownstream(msg, useContentLength);
  };

  const agentFramer = new JsonRpcStreamFramer((rawJson, useContentLength) => {
    inFlightAsync++;
    void handleParsedMessage(rawJson, useContentLength).finally(() => {
      inFlightAsync--;
      maybeCloseChildStdin();
    });
  });

  process.stdin.on("data", (chunk: Buffer) => agentFramer.push(chunk));
  process.stdin.on("end", () => {
    agentFramer.end();
    stdinEnded = true;
    maybeCloseChildStdin();
  });
}
