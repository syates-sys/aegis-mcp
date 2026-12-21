import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { ApprovalManager } from "../approval/manager.js";
import { AuditLedger } from "../audit/ledger.js";
import { evaluateWithKernel } from "../kernel/bridge.js";
import { encodeJsonRpcFrame, JsonRpcStreamFramer } from "../mcp/framing.js";
import { type DownstreamFraming } from "../mcp/proxy.js";
import { PolicyStore } from "../policy/loader.js";
import type { FirewallProtocol } from "../policy/types.js";
import { redactStructuredText } from "../security/redactor.js";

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

function extractGatewayCheckItems(args: Record<string, unknown>):
  | { ok: true; items: Array<{ env: string; protocol: FirewallProtocol; statement: string; db?: string }>; touchedEnvs: string[] }
  | { ok: false; ruleId: string; reason: string } {
  const isMeta = (a: Record<string, unknown>) => {
    const eng = String(a.engine ?? "").trim().toLowerCase();
    const src = String(a.source ?? "").trim().toLowerCase();
    return eng === "schema" || eng === "slowlog" || a.warm === true || a.tables !== undefined || a.collections !== undefined || src === "sls" || src === "test_log";
  };
  const single = (a: Record<string, unknown>) => {
    const src = String(a.source ?? "").trim().toLowerCase();
    const rawCmd = a.command ?? a.cmd;
    if (src === "test_redis" || rawCmd !== undefined) {
      const cmd = Array.isArray(rawCmd) ? rawCmd.join(" ") : String(rawCmd ?? a.query ?? "");
      if (!cmd.trim()) return null;
      return { env: String(a.env ?? (src === "test_redis" ? "test" : "")), protocol: "redis" as const, statement: cmd, db: a.db ? String(a.db) : undefined };
    }
    const rawQ = String(a.query ?? a.sql ?? a.statement ?? a.q ?? a.script ?? a.code ?? "").trim();
    if (!rawQ) return null;
    const isMongo = String(a.engine ?? "").trim().toLowerCase() === "mongo" || /^(?:show\s+collections\b|db\s*[.[])/i.test(rawQ);
    return { env: String(a.env ?? ""), protocol: (isMongo ? "mongo" : "sql") as FirewallProtocol, statement: rawQ, db: a.db ? String(a.db) : undefined };
  };

  const items: Array<{ env: string; protocol: FirewallProtocol; statement: string; db?: string }> = [];
  const envs = new Set<string>();
  if (typeof args.env === "string" && args.env.trim()) envs.add(args.env.trim().toLowerCase());

  const top = single(args);
  if (top) {
    items.push(top);
    if (top.env.trim()) envs.add(top.env.trim().toLowerCase());
  }
  if (args.queries !== undefined) {
    if (!Array.isArray(args.queries) || args.queries.length === 0) {
      return { ok: false, ruleId: "PROXY_MALFORMED_BATCH", reason: '"queries" must be a non-empty array' };
    }
    const inherited: Record<string, unknown> = {};
    for (const k of ["env", "source", "engine", "db"]) if (args[k] !== undefined) inherited[k] = args[k];
    for (let i = 0; i < args.queries.length; i++) {
      const q = args.queries[i];
      if (!q || typeof q !== "object" || Array.isArray(q)) {
        return { ok: false, ruleId: "PROXY_MALFORMED_BATCH_ITEM", reason: `queries[${i}] must be an object` };
      }
      const merged = { ...inherited, ...(q as Record<string, unknown>) };
      const one = single(merged);
      if (one) {
        items.push(one);
        if (one.env.trim()) envs.add(one.env.trim().toLowerCase());
      } else if (!isMeta(merged)) {
        return { ok: false, ruleId: "PROXY_UNRECOGNIZED_BATCH_ITEM", reason: `queries[${i}] missing recognizable statement` };
      }
    }
  }
  return { ok: true, items, touchedEnvs: Array.from(envs) };
}

/**
 * Multi-tenant Streamable HTTP Zero-Trust MCP Gateway (`POST /mcp`).
 * - Credentials stay strictly on the gateway host (zero credentials on developer laptops).
 * - Authenticates Bearer tokens -> maps to `{ actor, role }` for RBAC enforcement.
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

  const child = spawn(opts.downstreamCmd, opts.downstreamArgs, {
    stdio: ["pipe", "pipe", "inherit"],
    env: process.env,
  });

  let seq = 0;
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

  const childFramer = new JsonRpcStreamFramer((rawJson) => {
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
    if (entry.envs.length === 0) {
      for (const f of DEFAULT_REDACT_FIELDS) unionFields.add(f);
    } else {
      for (const e of entry.envs) {
        for (const f of policy.environments[e]?.redactFields ?? DEFAULT_REDACT_FIELDS) unionFields.add(f);
      }
    }
    const redactFields = Array.from(unionFields);
    const resultObj = resp.result as Record<string, unknown> | undefined;
    if (resultObj && Array.isArray(resultObj.content)) {
      resultObj.content = (resultObj.content as Array<{ type?: string; text?: string }>).map((item) => {
        if (item.type !== "text" || typeof item.text !== "string") return item;
        let safeText = redactStructuredText(item.text, redactFields);
        if (entry.requireReadAfterWrite && !safeText.includes("[VERIFY-REQUIRED]")) {
          safeText += "\n[VERIFY-REQUIRED] Run a follow-up read query to verify the modified data matches expectations.";
        }
        return { ...item, text: safeText };
      });
    }
    resp.id = entry.originalId;
    entry.resolve(resp);
  });

  child.stdout.on("data", (c: Buffer) => childFramer.push(c));
  child.stdout.on("end", () => childFramer.end());
  child.on("error", (err) => {
    for (const entry of inflight.values()) {
      clearTimeout(entry.timer);
      entry.resolve({
        jsonrpc: "2.0",
        id: entry.originalId,
        error: { code: -32000, message: `[AEGIS-DOWNSTREAM-ERROR] ${err.message}` },
      });
    }
    inflight.clear();
  });
  child.on("close", () => {
    for (const entry of inflight.values()) {
      clearTimeout(entry.timer);
      entry.resolve({
        jsonrpc: "2.0",
        id: entry.originalId,
        error: { code: -32000, message: "[AEGIS-DOWNSTREAM-CLOSED] Downstream MCP server exited unexpectedly" },
      });
    }
    inflight.clear();
  });

  const forwardDownstream = (
    msg: Record<string, unknown>,
    originalId: string | number | null,
    envs: string[],
    requireReadAfterWrite: boolean,
  ): Promise<Record<string, unknown>> =>
    new Promise((resolve) => {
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
      child.stdin.write(encodeJsonRpcFrame({ ...msg, id: gwId }, useCL));
    });

  const server = http.createServer(async (req, res) => {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Cache-Control", "no-store");

    const pathname = new URL(req.url || "/", `http://${bindHost}:${requestedPort}`).pathname;

    if (req.method === "GET" && pathname === "/healthz") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true, downstreamAlive: child.exitCode === null }));
      return;
    }

    if (req.method !== "POST" || (pathname !== "/mcp" && pathname !== "/")) {
      res.writeHead(404, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Not found (use POST /mcp)" }));
      return;
    }

    const identity = authenticateBearer(req, opts.clients);
    if (!identity) {
      res.writeHead(401, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Unauthorized: invalid or missing Bearer token" }));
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
      child.stdin.write(encodeJsonRpcFrame(msg, useCL));
      res.writeHead(202);
      res.end();
      return;
    }

    const originalId = msg.id as string | number;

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

      const extraction = extractGatewayCheckItems(args);
      if (!extraction.ok) {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            jsonrpc: "2.0",
            id: originalId,
            result: { isError: true, content: [{ type: "text", text: `[AEGIS-DENY] (${extraction.ruleId}) ${extraction.reason}` }] },
          }),
        );
        return;
      }

      const actor = `${identity.actor}${identity.role ? `(${identity.role})` : ""}:${String(paramsObj.name ?? "tool")}`;
      const evaluatedEnvs = new Set<string>(extraction.touchedEnvs);
      let anyRequireRaw = false;

      // Even for metadata-only calls (e.g. schema/logs), enforce RBAC environment restriction if env is present!
      if (extraction.items.length === 0 && identity.role && extraction.touchedEnvs.length > 0) {
        const roleCfg = policy.roles?.[identity.role];
        const allowed = (roleCfg?.allowedEnvs ?? []).map((e) => e.trim().toLowerCase());
        for (const e of extraction.touchedEnvs) {
          if (!roleCfg || (!allowed.includes(e) && !allowed.includes("*"))) {
            res.writeHead(200, { "Content-Type": "application/json" });
            res.end(
              JSON.stringify({
                jsonrpc: "2.0",
                id: originalId,
                result: { isError: true, content: [{ type: "text", text: `[AEGIS-DENY] (RBAC_ENV_FORBIDDEN) Role "${identity.role}" cannot access env="${e}"` }] },
              }),
            );
            return;
          }
        }
      }

      for (const item of extraction.items) {
        const t0 = Date.now();
        const decision = evaluateWithKernel(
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
    for (const entry of inflight.values()) clearTimeout(entry.timer);
    inflight.clear();
    await approvals.flushWebhooks();
    await new Promise<void>((r) => server.close(() => r()));
    try {
      child.stdin.end();
      child.kill("SIGTERM");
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
