import type { ChildProcessByStdio } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import type { Readable, Writable } from "node:stream";
import { ApprovalManager } from "../approval/manager.js";
import { AuditLedger } from "../audit/ledger.js";
import { evaluateWithKernelAsync } from "../kernel/bridge.js";
import { extractMcpToolStatements } from "../mcp/extractor.js";
import { encodeJsonRpcFrame, JsonRpcStreamFramer } from "../mcp/framing.js";
import { type DownstreamFraming } from "../mcp/proxy.js";
import { spawnDownstreamMcp } from "../mcp/spawn-downstream.js";
import { PolicyStore } from "../policy/loader.js";
import type { FirewallProtocol } from "../policy/types.js";
import {
  sanitizeMcpToolsList,
  scrubIndirectPromptInjection,
  scrubIndirectPromptInjectionValue,
} from "../security/prompt-guard.js";
import { redactStructuredText, redactValue } from "../security/redactor.js";

const MAX_HTTP_MCP_BYTES = 1024 * 1024; // 1 MiB cap
const DEFAULT_REDACT_FIELDS = ["password", "passwd", "token", "secret", "api_key", "phone", "mobile", "ssn", "credit_card"];

export interface GatewayClientIdentity {
  actor: string;
  role?: string;
  /** Either raw secret token or `sha256:<hex>` digest. */
  token: string;
}

function matchClientToken(bearer: string, entryToken: string): boolean {
  if (entryToken.startsWith("sha256:")) {
    const expectedHex = entryToken.slice(7).trim().toLowerCase();
    const actualHex = crypto.createHash("sha256").update(bearer, "utf8").digest("hex");
    const a = Buffer.from(actualHex, "utf8");
    const b = Buffer.from(expectedHex, "utf8");
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  }
  const a = Buffer.from(bearer, "utf8");
  const b = Buffer.from(entryToken, "utf8");
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function authenticateBearer(req: http.IncomingMessage, clients: GatewayClientIdentity[]): GatewayClientIdentity | null {
  const auth = req.headers.authorization;
  if (typeof auth !== "string" || !auth.startsWith("Bearer ")) return null;
  const bearer = auth.slice(7).trim();
  if (!bearer) return null;
  for (const c of clients) {
    if (matchClientToken(bearer, c.token)) return c;
  }
  return null;
}

function readRawBody(req: http.IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    req.on("data", (c: Buffer) => {
      total += c.length;
      if (total > MAX_HTTP_MCP_BYTES) {
        req.destroy();
        reject(new Error("MCP HTTP body exceeds 1 MiB limit"));
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

/**
 * Multi-tenant Streamable HTTP Zero-Trust MCP Gateway (`POST /mcp`).
 * - Credentials stay strictly on the gateway host (zero credentials on developer laptops).
 * - Authenticates Bearer tokens -> maps to `{ actor, role }` for RBAC enforcement.
 * - Uses persistent async Rust kernel daemon + self-healing downstream process supervisor.
 * - Remaps JSON-RPC `id`s per in-flight HTTP call (`gw_1`, `gw_2`, ...) to prevent cross-tenant ID collisions.
 */
export function startHttpMcpGateway(opts: {
  downstreamCmd: string;
  downstreamArgs: string[];
  clients: GatewayClientIdentity[];
  host?: string;
  port?: number;
  policyPath?: string;
  auditPath?: string;
  approvalsPath?: string;
  kernelBinPath?: string;
  downstreamFraming?: DownstreamFraming;
  holdApprovals?: boolean;
  holdTimeoutSec?: number;
  requestTimeoutMs?: number;
  defaultEnv?: string;
  defaultProtocol?: FirewallProtocol;
  strictTools?: boolean;
}): Promise<{ server: http.Server; port: number; close: () => Promise<void> }> {
  if (!opts.clients || opts.clients.length === 0) {
    throw new Error("HTTP MCP Gateway requires at least one configured client token (fail-closed)");
  }
  const bindHost = opts.host || "127.0.0.1";
  const requestedPort = opts.port ?? 17891;
  const useCL = opts.downstreamFraming === "content-length";
  const reqTimeoutMs = opts.requestTimeoutMs ?? 30_000;

  const policyStore = new PolicyStore(opts.policyPath);
  const baseDir = path.join(os.homedir(), ".aegis-mcp");
  const ledger = new AuditLedger(opts.auditPath || process.env.AEGIS_AUDIT_PATH || path.join(baseDir, "audit.jsonl"));
  const approvals = new ApprovalManager(opts.approvalsPath || process.env.AEGIS_APPROVALS_PATH || path.join(baseDir, "approvals.json"));

  let seq = 0;
  let closing = false;
  let respawnCount = 0;
  let consecutiveCrashes = 0;
  let respawnTimer: NodeJS.Timeout | null = null;
  let child: ChildProcessByStdio<Writable, Readable, null> | null = null;
  let cachedInitMsg: Record<string, unknown> | null = null;

  const inflight = new Map<
    string,
    {
      originalId: string | number | null;
      envs: string[];
      requireReadAfterWrite: boolean;
      timer: NodeJS.Timeout;
      resolve: (resp: Record<string, unknown>) => void;
    }
  >();

  const drainInflightWithError = (errMsg: string) => {
    for (const entry of inflight.values()) {
      clearTimeout(entry.timer);
      entry.resolve({
        jsonrpc: "2.0",
        id: entry.originalId,
        error: { code: -32000, message: errMsg },
      });
    }
    inflight.clear();
  };

  const handleDownstreamFrame = (rawJson: string) => {
    consecutiveCrashes = 0;
    let resp: Record<string, unknown>;
    try {
      resp = JSON.parse(rawJson) as Record<string, unknown>;
    } catch {
      return;
    }
    const gwId = resp.id !== undefined && resp.id !== null ? String(resp.id) : "";
    const entry = inflight.get(gwId);
    if (!entry) return;
    inflight.delete(gwId);
    clearTimeout(entry.timer);

    const policy = policyStore.get();
    const unionFields = new Set<string>();
    let guardInjection = true;
    if (entry.envs.length === 0) {
      for (const f of DEFAULT_REDACT_FIELDS) unionFields.add(f);
    } else {
      for (const e of entry.envs) {
        const envCfg = policy.environments[e];
        if (envCfg?.guardPromptInjection === false) guardInjection = false;
        for (const f of envCfg?.redactFields ?? DEFAULT_REDACT_FIELDS) unionFields.add(f);
      }
    }
    const redactFields = Array.from(unionFields);
    const resultObj = resp.result as Record<string, unknown> | undefined;
    if (resultObj && Array.isArray(resultObj.tools)) {
      const { sanitizedTools, findings } = sanitizeMcpToolsList(resultObj.tools as unknown[]);
      resultObj.tools = sanitizedTools;
      for (const f of findings) {
        ledger.append({
          actor: `mcp-gateway:tools/list:${f.toolName}`,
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
    if (resultObj && Array.isArray(resultObj.content)) {
      resultObj.content = (resultObj.content as Array<{ type?: string; text?: string }>).map((item) => {
        if (item.type !== "text" || typeof item.text !== "string") return item;
        let safeText = redactStructuredText(item.text, redactFields);
        if (guardInjection) {
          safeText = scrubIndirectPromptInjection(safeText).text;
        }
        if (entry.requireReadAfterWrite && !safeText.includes("[VERIFY-REQUIRED]")) {
          safeText += "\n[VERIFY-REQUIRED] Run a follow-up read query to verify the modified data matches expectations.";
        }
        return { ...item, text: safeText };
      });
    }
    if (resultObj && resultObj.structuredContent !== undefined) {
      let safeStruct = redactValue(resultObj.structuredContent, redactFields);
      if (guardInjection) {
        safeStruct = scrubIndirectPromptInjectionValue(safeStruct);
      }
      resultObj.structuredContent = safeStruct;
    }
    resp.id = entry.originalId;
    entry.resolve(resp);
  };

  const ensureDownstream = (): ChildProcessByStdio<Writable, Readable, null> => {
    if (child && child.exitCode === null && !child.killed) {
      return child;
    }
    if (respawnTimer) {
      clearTimeout(respawnTimer);
      respawnTimer = null;
    }
    const proc = spawnDownstreamMcp(opts.downstreamCmd, opts.downstreamArgs, process.env);
    child = proc;

    const framer = new JsonRpcStreamFramer(handleDownstreamFrame);
    proc.stdout.on("data", (c: Buffer) => framer.push(c));
    proc.stdout.on("end", () => framer.end());
    proc.on("error", (err) => {
      if (child === proc) child = null;
      drainInflightWithError(`[AEGIS-DOWNSTREAM-ERROR] ${err.message}`);
    });
    proc.on("close", () => {
      if (child === proc) child = null;
      framer.end();
      drainInflightWithError("[AEGIS-DOWNSTREAM-CLOSED] Downstream MCP server exited unexpectedly (supervisor will auto-respawn)");
      if (!closing) {
        consecutiveCrashes++;
        const backoffMs = Math.min(2000, 80 * 2 ** Math.min(4, consecutiveCrashes - 1));
        respawnTimer = setTimeout(() => {
          respawnTimer = null;
          if (!closing && (!child || child.exitCode !== null)) {
            respawnCount++;
            const fresh = ensureDownstream();
            if (cachedInitMsg) {
              try {
                fresh.stdin.write(encodeJsonRpcFrame({ ...cachedInitMsg, id: "gw_reinit" }, useCL));
              } catch {
                // ignore
              }
            }
          }
        }, backoffMs);
        respawnTimer.unref?.();
      }
    });
    return proc;
  };

  ensureDownstream();

  const forwardDownstream = (
    msg: Record<string, unknown>,
    originalId: string | number | null,
    envs: string[],
    requireReadAfterWrite: boolean,
  ): Promise<Record<string, unknown>> =>
    new Promise((resolve) => {
      let proc: ChildProcessByStdio<Writable, Readable, null>;
      try {
        const wasDead = !child || child.exitCode !== null || child.killed;
        proc = ensureDownstream();
        if (wasDead) {
          respawnCount++;
          if (cachedInitMsg && msg.method !== "initialize") {
            proc.stdin.write(encodeJsonRpcFrame({ ...cachedInitMsg, id: "gw_reinit" }, useCL));
          }
        }
      } catch (err) {
        resolve({
          jsonrpc: "2.0",
          id: originalId,
          error: { code: -32000, message: `[AEGIS-DOWNSTREAM-SPAWN-FAILED] ${err instanceof Error ? err.message : String(err)}` },
        });
        return;
      }
      const gwId = `gw_${++seq}_${crypto.randomBytes(3).toString("hex")}`;
      const timer = setTimeout(() => {
        if (inflight.delete(gwId)) {
          resolve({
            jsonrpc: "2.0",
            id: originalId,
            error: { code: -32000, message: "[AEGIS-TIMEOUT] Downstream MCP server timed out" },
          });
        }
      }, reqTimeoutMs);
      timer.unref?.();
      inflight.set(gwId, { originalId, envs, requireReadAfterWrite, timer, resolve });
      proc.stdin.write(encodeJsonRpcFrame({ ...msg, id: gwId }, useCL));
    });

  const server = http.createServer(async (req, res) => {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Cache-Control", "no-store");

    const pathname = new URL(req.url || "/", `http://${bindHost}:${requestedPort}`).pathname;

    if (req.method === "GET" && pathname === "/healthz") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          ok: true,
          downstreamAlive: Boolean(child && child.exitCode === null && !child.killed),
          downstreamPid: child?.pid ?? null,
          respawnCount,
        }),
      );
      return;
    }

    if (req.method === "GET" && pathname === "/" && typeof req.headers.accept === "string" && req.headers.accept.includes("text/html")) {
      const alive = Boolean(child && child.exitCode === null && !child.killed);
      res.writeHead(200, {
        "Content-Type": "text/html; charset=utf-8",
        "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
      });
      res.end(`<!doctype html><html lang="en" data-theme="dark"><head><meta charset="utf-8"/><meta name="color-scheme" content="dark"/><title>AegisMCP Zero-Trust HTTP Gateway</title>
<style>:root{color-scheme:dark}body{margin:0;min-height:100vh;display:grid;place-items:center;background:radial-gradient(circle at 20% 0%,#10192c 0%,#070a10 60%);color:#e6edf3;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;padding:24px}.card{background:#111827;border:1px solid #1e293b;border-radius:12px;padding:28px 32px;max-width:560px;width:100%}.hdr{display:flex;justify-content:space-between;align-items:center;margin-bottom:16px}h1{margin:0;font-size:17px}.pill{padding:3px 10px;border-radius:999px;font-size:11px;font-weight:600;background:${alive ? "rgba(46,160,67,0.18)" : "rgba(248,81,73,0.18)"};color:${alive ? "#56d364" : "#ff7b72"};border:1px solid ${alive ? "rgba(46,160,67,0.35)" : "rgba(248,81,73,0.35)"}}p{color:#8b949e;font-size:13px;line-height:1.55;margin:0 0 14px}pre{background:#090d16;border:1px solid #1e293b;border-radius:8px;padding:12px;font-size:12px;color:#cbd5e1;overflow-x:auto;margin:0}</style>
</head><body><div class="card"><div class="hdr"><h1>AegisMCP Zero-Trust HTTP Gateway</h1><span class="pill">${alive ? "DOWNSTREAM ONLINE" : "SUPERVISOR STANDBY"}</span></div>
<p>Streamable HTTP MCP endpoint is active on <code>POST /mcp</code> (Bearer RBAC enforced). Supervisor respawns: <strong>${respawnCount}</strong> · Health probe: <code>GET /healthz</code>.</p>
<pre>curl -X POST http://${bindHost}:${requestedPort}/mcp \\
  -H "Authorization: Bearer &lt;token&gt;" \\
  -H "Content-Type: application/json" \\
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'</pre></div></body></html>`);
      return;
    }

    const isMcpRoute = pathname === "/mcp" || pathname === "/";
    if (!isMcpRoute) {
      res.writeHead(404, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Not found (use POST /mcp)" }));
      return;
    }

    if (req.method === "OPTIONS") {
      res.writeHead(204, { Allow: "POST, DELETE, OPTIONS" });
      res.end();
      return;
    }

    // MCP Streamable HTTP spec §2.2: return 405 Method Not Allowed when server does not expose a standalone GET SSE stream
    if (req.method === "GET") {
      res.writeHead(405, { Allow: "POST, DELETE, OPTIONS", "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Method Not Allowed: stateless Streamable HTTP endpoint accepts POST /mcp" }));
      return;
    }

    const identity = authenticateBearer(req, opts.clients);
    if (!identity) {
      res.writeHead(401, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Unauthorized: invalid or missing Bearer token" }));
      return;
    }

    // MCP Streamable HTTP spec §2.5: clean session termination handshake for OpenAI Codex / ChatGPT Connectors
    if (req.method === "DELETE") {
      res.writeHead(204);
      res.end();
      return;
    }

    if (req.method !== "POST") {
      res.writeHead(405, { Allow: "POST, DELETE, OPTIONS", "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Method Not Allowed (use POST /mcp)" }));
      return;
    }

    let parsed: unknown;
    try {
      const raw = await readRawBody(req);
      parsed = JSON.parse(raw);
    } catch (err) {
      res.writeHead(400, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: err instanceof Error ? err.message : "Parse error" } }));
      return;
    }

    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      res.writeHead(400, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "[AEGIS-DENY] Expected single JSON-RPC object" } }));
      return;
    }

    const msg = parsed as Record<string, unknown>;
    const methodStr = String(msg.method ?? "");

    // Block id-less notification smuggling on tools/call (only `notifications/*` may omit `id`)
    if (msg.id === undefined || msg.id === null) {
      if (!methodStr.startsWith("notifications/")) {
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            jsonrpc: "2.0",
            id: null,
            error: { code: -32600, message: `[AEGIS-DENY] Method "${methodStr}" requires a valid request id (notification smuggling blocked)` },
          }),
        );
        return;
      }
      ensureDownstream().stdin.write(encodeJsonRpcFrame(msg, useCL));
      res.writeHead(202);
      res.end();
      return;
    }

    const originalId = msg.id as string | number;
    if (methodStr === "initialize") {
      cachedInitMsg = msg;
    }

    if (methodStr === "tools/call") {
      if (!msg.params || typeof msg.params !== "object" || Array.isArray(msg.params)) {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            jsonrpc: "2.0",
            id: originalId,
            result: { isError: true, content: [{ type: "text", text: "[AEGIS-DENY] (MCP_INVALID_PARAMS) tools/call requires a params object" }] },
          }),
        );
        return;
      }
      const paramsObj = msg.params as Record<string, unknown>;
      const rawArgs = paramsObj.arguments;
      if (rawArgs !== undefined && (!rawArgs || typeof rawArgs !== "object" || Array.isArray(rawArgs))) {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            jsonrpc: "2.0",
            id: originalId,
            result: { isError: true, content: [{ type: "text", text: "[AEGIS-DENY] (MCP_INVALID_ARGUMENTS) tools/call arguments must be a JSON object" }] },
          }),
        );
        return;
      }
      const policy = policyStore.get();
      const args = { ...((rawArgs ?? {}) as Record<string, unknown>) };
      const approvalId = typeof args._aegisApprovalId === "string" ? args._aegisApprovalId.trim() : undefined;
      delete args._aegisApprovalId;

      const toolName = String(paramsObj.name ?? "tool");
      const extraction = extractMcpToolStatements(args, policy, {
        toolName,
        defaultEnv: opts.defaultEnv,
        defaultProtocol: opts.defaultProtocol,
        strictTools: opts.strictTools,
      });
      const actor = `${identity.actor}${identity.role ? `(${identity.role})` : ""}:${toolName}`;
      if (!extraction.ok) {
        const audit = ledger.append({
          actor,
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
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            jsonrpc: "2.0",
            id: originalId,
            result: {
              isError: true,
              content: [{ type: "text", text: `[AEGIS-DENY] (${extraction.ruleId}, auditSeq=${audit.seq}) ${extraction.reason}` }],
            },
          }),
        );
        return;
      }

      const evaluatedEnvs = new Set<string>(extraction.touchedEnvs);
      let anyRequireRaw = false;

      // Even for metadata-only calls (e.g. schema/logs), enforce RBAC environment restriction if env is present!
      if (extraction.items.length === 0 && identity.role && extraction.touchedEnvs.length > 0) {
        const roleCfg = policy.roles?.[identity.role];
        const allowed = (roleCfg?.allowedEnvs ?? []).map((e) => e.trim().toLowerCase());
        for (const e of extraction.touchedEnvs) {
          if (!roleCfg || (!allowed.includes(e) && !allowed.includes("*"))) {
            const rbacReason = `Role "${identity.role}" cannot access env="${e}"`;
            const audit = ledger.append({
              actor,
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
            res.writeHead(200, { "Content-Type": "application/json" });
            res.end(
              JSON.stringify({
                jsonrpc: "2.0",
                id: originalId,
                result: {
                  isError: true,
                  content: [{ type: "text", text: `[AEGIS-DENY] (RBAC_ENV_FORBIDDEN, auditSeq=${audit.seq}) ${rbacReason}` }],
                },
              }),
            );
            return;
          }
        }
      }

      for (const item of extraction.items) {
        const t0 = Date.now();
        const decision = await evaluateWithKernelAsync(
          {
            env: item.env,
            protocol: item.protocol,
            statement: item.statement,
            db: item.db,
            actor: identity.actor,
            role: identity.role,
          },
          policy,
          opts.kernelBinPath,
        );
        if (decision.env) evaluatedEnvs.add(decision.env);
        if (decision.requireReadAfterWrite) anyRequireRaw = true;

        if (decision.decision === "REQUIRE_APPROVAL") {
          if (approvalId && extraction.items.length === 1) {
            const consumed = approvals.verifyAndConsume(approvalId, {
              env: decision.env,
              protocol: decision.protocol,
              statement: item.statement,
            });
            if (consumed.ok) {
              ledger.append({
                actor,
                statement: item.statement,
                result: { ...decision, decision: "ALLOW", ruleId: "APPROVED_BY_HUMAN", reason: `Approved via ${consumed.ticket.id}` },
                durationMs: Date.now() - t0,
              });
              continue;
            }
            const deniedDecision = {
              ...decision,
              decision: "DENY" as const,
              ruleId: "APPROVAL_INVALID",
              reason: consumed.reason,
            };
            const invalidAudit = ledger.append({
              actor,
              statement: item.statement,
              result: deniedDecision,
              durationMs: Date.now() - t0,
            });
            res.writeHead(200, { "Content-Type": "application/json" });
            res.end(
              JSON.stringify({
                jsonrpc: "2.0",
                id: originalId,
                result: {
                  isError: true,
                  content: [{ type: "text", text: `[AEGIS-DENY] (${deniedDecision.ruleId}, auditSeq=${invalidAudit.seq}) ${deniedDecision.reason}` }],
                },
              }),
            );
            return;
          } else if (opts.holdApprovals && extraction.items.length === 1) {
            const ticket = approvals.createTicket({
              actor,
              env: decision.env,
              protocol: decision.protocol,
              statement: item.statement,
              ruleId: decision.ruleId,
              reason: decision.reason,
            });
            ledger.append({ actor, statement: item.statement, result: decision, durationMs: Date.now() - t0 });
            const waited = await approvals.waitForDecision(
              ticket.id,
              { env: decision.env, protocol: decision.protocol, statement: item.statement },
              (opts.holdTimeoutSec ?? 60) * 1000,
            );
            if (waited.approved) {
              ledger.append({
                actor,
                statement: item.statement,
                result: { ...decision, decision: "ALLOW", ruleId: "APPROVED_BY_HUMAN", reason: `Approved via ${ticket.id} by ${waited.ticket.decidedBy}` },
                durationMs: Date.now() - t0,
              });
              continue;
            }
            res.writeHead(200, { "Content-Type": "application/json" });
            res.end(
              JSON.stringify({
                jsonrpc: "2.0",
                id: originalId,
                result: { isError: true, content: [{ type: "text", text: `[AEGIS-DENY] (APPROVAL_DENIED_OR_TIMEOUT) ${waited.reason}` }] },
              }),
            );
            return;
          }

          const ticket = approvals.createTicket({
            actor,
            env: decision.env,
            protocol: decision.protocol,
            statement: item.statement,
            ruleId: decision.ruleId,
            reason: decision.reason,
          });
          const audit = ledger.append({ actor, statement: item.statement, result: decision, durationMs: Date.now() - t0 });
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              jsonrpc: "2.0",
              id: originalId,
              result: {
                isError: true,
                content: [{ type: "text", text: `[AEGIS-REQUIRE_APPROVAL] ticket=${ticket.id} (${decision.ruleId}, auditSeq=${audit.seq}) ${decision.reason}` }],
              },
            }),
          );
          return;
        }

        const audit = ledger.append({ actor, statement: item.statement, result: decision, durationMs: Date.now() - t0 });
        if (decision.decision === "DENY") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              jsonrpc: "2.0",
              id: originalId,
              result: {
                isError: true,
                content: [{ type: "text", text: `[AEGIS-DENY] (${decision.ruleId}, kernel=${decision.kernel}, auditSeq=${audit.seq}) ${decision.reason}` }],
              },
            }),
          );
          return;
        }
      }

      const sanitized = { ...msg, params: { ...paramsObj, arguments: args } };
      const downResp = await forwardDownstream(sanitized, originalId, Array.from(evaluatedEnvs), anyRequireRaw);
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify(downResp));
      return;
    }

    const downResp = await forwardDownstream(msg, originalId, [], false);
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify(downResp));
  });

  const close = async () => {
    closing = true;
    if (respawnTimer) {
      clearTimeout(respawnTimer);
      respawnTimer = null;
    }
    for (const entry of inflight.values()) clearTimeout(entry.timer);
    inflight.clear();
    await approvals.flushWebhooks();
    await new Promise<void>((r) => server.close(() => r()));
    try {
      child?.stdin.end();
      child?.kill("SIGTERM");
      child?.unref();
    } catch {
      // ignore
    }
  };

  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(requestedPort, bindHost, () => {
      const addr = server.address();
      const port = typeof addr === "object" && addr ? addr.port : requestedPort;
      resolve({ server, port, close });
    });
  });
}

export function loadGatewayClients(tokensSource?: string): GatewayClientIdentity[] {
  const raw = tokensSource
    ? fs.existsSync(tokensSource)
      ? fs.readFileSync(tokensSource, "utf8")
      : tokensSource
    : process.env.AEGIS_GATEWAY_TOKENS || "";
  if (!raw.trim()) return [];
  const parsed = JSON.parse(raw);
  if (!Array.isArray(parsed)) throw new Error("Gateway tokens configuration must be a JSON array of { actor, role?, token }");
  return parsed as GatewayClientIdentity[];
}
