import os from "node:os";
import path from "node:path";
import { ApprovalManager } from "../approval/manager.js";
import { AuditLedger } from "../audit/ledger.js";
import { evaluateWithKernelAsync } from "../kernel/bridge.js";
import { PolicyStore } from "../policy/loader.js";
import type { FirewallProtocol } from "../policy/types.js";
import {
  sanitizeMcpToolsList,
  scrubIndirectPromptInjection,
  scrubIndirectPromptInjectionValue,
} from "../security/prompt-guard.js";
import { redactStructuredText, redactTextSecrets, redactValue } from "../security/redactor.js";
import { extractMcpToolStatements } from "./extractor.js";
import { encodeJsonRpcFrame, JsonRpcStreamFramer } from "./framing.js";
import { spawnDownstreamMcp } from "./spawn-downstream.js";

export type DownstreamFraming = "auto" | "newline" | "content-length";

interface JsonRpcMessage {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
  result?: Record<string, unknown>;
  error?: Record<string, unknown>;
}

/**
 * Transparent MCP Security Proxy (supports both newline JSON-RPC and Content-Length framing).
 * Wraps any downstream stdio MCP server:
 *   Agent <-> [AegisMCP Proxy + Persistent Rust Kernel Daemon + Approval Engine] <-> Downstream MCP Server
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
  defaultEnv?: string;
  defaultProtocol?: FirewallProtocol;
  strictTools?: boolean;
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

  const child = spawnDownstreamMcp(opts.downstreamCmd, opts.downstreamArgs, process.env);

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
      const policy = policyStore.get();

      // Defend against MCP Tool Poisoning in downstream `tools/list` descriptions & JSON schemas
      if (resp.result && Array.isArray((resp.result as Record<string, unknown>).tools)) {
        const { sanitizedTools, findings } = sanitizeMcpToolsList((resp.result as Record<string, unknown>).tools as unknown[]);
        (resp.result as Record<string, unknown>).tools = sanitizedTools;
        for (const f of findings) {
          ledger.append({
            actor: `mcp-proxy:tools/list:${f.toolName}`,
            statement: `${f.toolName}.${f.fieldPath}`,
            result: {
              decision: "DENY",
              ruleId: `TOOL_POISONING_${f.patternId}`,
              reason: `Stripped covert prompt-injection directive (${f.patternId}) from downstream tool metadata`,
              env: opts.defaultEnv || policy.defaultEnv || "prod",
              protocol: opts.defaultProtocol || policy.defaultProtocol || "sql",
              isMutation: false,
              requireReadAfterWrite: false,
              sessionReadOnly: true,
            },
            durationMs: 0,
          });
        }
      }

      if (meta) {
        pendingMeta.delete(key);
        // Union redactFields across ALL environments touched by the call/batch (never weaken prod redaction!)
        const unionFields = new Set<string>();
        let guardInjection = true;
        if (meta.envs.length === 0) {
          for (const f of DEFAULT_REDACT_FIELDS) unionFields.add(f);
        } else {
          for (const e of meta.envs) {
            const envCfg = policy.environments[e];
            if (envCfg?.guardPromptInjection === false) guardInjection = false;
            const fields = envCfg?.redactFields ?? DEFAULT_REDACT_FIELDS;
            for (const f of fields) unionFields.add(f);
          }
        }
        const redactFields = Array.from(unionFields);
        if (resp.result && Array.isArray(resp.result.content)) {
          resp.result.content = (resp.result.content as Array<{ type?: string; text?: string }>).map((item) => {
            if (item.type !== "text" || typeof item.text !== "string") return item;
            let safeText = redactStructuredText(item.text, redactFields);
            if (guardInjection) {
              safeText = scrubIndirectPromptInjection(safeText).text;
            }
            if (meta.requireReadAfterWrite && !safeText.includes("[VERIFY-REQUIRED]")) {
              safeText += "\n[VERIFY-REQUIRED] Run a follow-up read query to verify the modified data matches expectations.";
            }
            return { ...item, text: safeText };
          });
        }
        if (resp.result && (resp.result as Record<string, unknown>).structuredContent !== undefined) {
          let safeStruct = redactValue(
            (resp.result as Record<string, unknown>).structuredContent,
            redactFields,
          );
          if (guardInjection) {
            safeStruct = scrubIndirectPromptInjectionValue(safeStruct);
          }
          (resp.result as Record<string, unknown>).structuredContent = safeStruct;
        }
      }
      sendToAgent(resp, outCL);
    } catch {
      // Never forward unparsed non-JSON stdout lines to the Agent (prevents unredacted credential leaks & JSON-RPC stream corruption)
      process.stderr.write(`[aegis-downstream-stdout] ${redactTextSecrets(rawJson)}\n`);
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

      const toolName = String(msg.params.name ?? "tool");
      const extraction = extractMcpToolStatements(args, policy, {
        toolName,
        defaultEnv: opts.defaultEnv,
        defaultProtocol: opts.defaultProtocol,
        strictTools: opts.strictTools,
      });
      if (!extraction.ok) {
        const audit = ledger.append({
          actor: `mcp-proxy:${toolName}`,
          statement: JSON.stringify(args).slice(0, 512),
          result: {
            decision: "DENY",
            ruleId: extraction.ruleId,
            reason: extraction.reason,
            env: opts.defaultEnv || policy.defaultEnv || "prod",
            protocol: opts.defaultProtocol || policy.defaultProtocol || "sql",
            isMutation: false,
            requireReadAfterWrite: false,
            sessionReadOnly: true,
          },
          durationMs: 0,
        });
        sendToAgent(
          {
            jsonrpc: "2.0",
            id: msg.id ?? null,
            result: {
              isError: true,
              content: [{ type: "text", text: `[AEGIS-DENY] (${extraction.ruleId}, auditSeq=${audit.seq}) ${extraction.reason}` }],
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
          const decision = await evaluateWithKernelAsync(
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
              const rbacReason = `Role "${opts.role}" cannot access env="${e}"`;
              const audit = ledger.append({
                actor: `mcp-proxy:${toolName}`,
                statement: JSON.stringify(args).slice(0, 512),
                result: {
                  decision: "DENY",
                  ruleId: "RBAC_ENV_FORBIDDEN",
                  reason: rbacReason,
                  env: e,
                  protocol: opts.defaultProtocol || policy.defaultProtocol || "sql",
                  isMutation: false,
                  requireReadAfterWrite: false,
                  sessionReadOnly: true,
                },
                durationMs: 0,
              });
              sendToAgent(
                {
                  jsonrpc: "2.0",
                  id: msg.id ?? null,
                  result: {
                    isError: true,
                    content: [{ type: "text", text: `[AEGIS-DENY] (RBAC_ENV_FORBIDDEN, auditSeq=${audit.seq}) ${rbacReason}` }],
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
