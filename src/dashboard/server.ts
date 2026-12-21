import crypto from "node:crypto";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { ApprovalManager } from "../approval/manager.js";
import { AuditLedger } from "../audit/ledger.js";

const MAX_BODY_BYTES = 32 * 1024;

function timingSafeTokenMatch(provided: string, expected: string): boolean {
  const a = Buffer.from(provided, "utf8");
  const b = Buffer.from(expected, "utf8");
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function isAllowedHostHeader(hostHdr: string | undefined, bindHost: string, port: number): boolean {
  if (!hostHdr) return false;
  const allowed = new Set([
    `${bindHost}:${port}`,
    bindHost,
    ...(bindHost === "127.0.0.1" || bindHost === "localhost"
      ? [`127.0.0.1:${port}`, `localhost:${port}`, "127.0.0.1", "localhost"]
      : []),
  ]);
  return allowed.has(hostHdr.trim().toLowerCase());
}

function readJsonBody(req: http.IncomingMessage): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    req.on("data", (c: Buffer) => {
      total += c.length;
      if (total > MAX_BODY_BYTES) {
        req.destroy();
        reject(new Error("Payload too large"));
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8").trim();
      if (!raw) {
        resolve({});
        return;
      }
      try {
        const parsed = JSON.parse(raw);
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          reject(new Error("Expected JSON object"));
          return;
        }
        resolve(parsed as Record<string, unknown>);
      } catch {
        reject(new Error("Invalid JSON"));
      }
    });
    req.on("error", reject);
  });
}

function renderDashboardHtml(): string {
  // Zero innerHTML with untrusted data: all dynamic fields use DOM textContent to prevent Stored XSS.
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>AegisMCP — Zero-Trust Security Console</title>
<style>
  :root { color-scheme: dark; --bg: #0b0f17; --card: #131a26; --border: #233044; --fg: #e6edf3; --muted: #8b949e; --ok: #2ea043; --warn: #d29922; --err: #f85149; --accent: #58a6ff; }
  body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: var(--bg); color: var(--fg); padding: 24px; }
  header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 20px; border-bottom: 1px solid var(--border); padding-bottom: 14px; }
  h1 { font-size: 18px; margin: 0; }
  .grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 24px; }
  .stat { background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 14px; }
  .stat-label { font-size: 12px; color: var(--muted); }
  .stat-val { font-size: 22px; font-weight: 600; margin-top: 6px; }
  .panel { background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 16px; margin-bottom: 20px; }
  h2 { font-size: 15px; margin: 0 0 12px 0; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }
  th { color: var(--muted); font-weight: 500; }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; word-break: break-all; }
  button { cursor: pointer; border: 1px solid var(--border); border-radius: 6px; padding: 5px 10px; font-size: 12px; font-weight: 600; margin-right: 6px; color: #fff; }
  .btn-ok { background: var(--ok); border-color: var(--ok); }
  .btn-err { background: var(--err); border-color: var(--err); }
  .badge { display: inline-block; padding: 2px 7px; border-radius: 12px; font-size: 11px; font-weight: 600; }
  .b-ok { background: rgba(46,160,67,0.2); color: #56d364; }
  .b-err { background: rgba(248,81,73,0.2); color: #ff7b72; }
  .b-warn { background: rgba(210,153,34,0.2); color: #e3b341; }
</style>
</head>
<body>
  <header>
    <h1>AegisMCP — Deterministic AI Agent Firewall Console</h1>
    <div id="chainBadge" class="badge">Checking Ledger...</div>
  </header>
  <div class="grid">
    <div class="stat"><div class="stat-label">Audit Entries</div><div id="stTotal" class="stat-val">-</div></div>
    <div class="stat"><div class="stat-label">Blocked (DENY)</div><div id="stDeny" class="stat-val">-</div></div>
    <div class="stat"><div class="stat-label">Pending Approvals</div><div id="stPending" class="stat-val">-</div></div>
    <div class="stat"><div class="stat-label">Hash Chain Integrity</div><div id="stChain" class="stat-val">-</div></div>
  </div>
  <div class="panel">
    <h2>Pending Human Approvals</h2>
    <table>
      <thead><tr><th>Ticket</th><th>Env / Proto</th><th>Rule</th><th>Statement</th><th>Action</th></tr></thead>
      <tbody id="apvBody"></tbody>
    </table>
  </div>
  <div class="panel">
    <h2>Recent Tamper-Evident Audit Ledger</h2>
    <table>
      <thead><tr><th>#</th><th>Time</th><th>Env</th><th>Decision</th><th>Rule</th><th>Statement</th><th>SHA-256</th></tr></thead>
      <tbody id="auditBody"></tbody>
    </table>
  </div>
<script>
  const params = new URLSearchParams(location.search);
  const urlTok = params.get("token");
  if (urlTok) {
    sessionStorage.setItem("aegis_token", urlTok);
    history.replaceState({}, "", location.pathname);
  }
  const getToken = () => sessionStorage.getItem("aegis_token") || "";

  function el(tag, text, cls) {
    const n = document.createElement(tag);
    if (text !== undefined) n.textContent = String(text);
    if (cls) n.className = cls;
    return n;
  }

  async function decideTicket(id, action) {
    const res = await fetch("/api/approvals/" + encodeURIComponent(id) + "/" + action, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Aegis-Token": getToken() },
      body: JSON.stringify({ by: "web-console" })
    });
    if (!res.ok) alert("Action failed: " + (await res.text()));
    await refresh();
  }

  async function refresh() {
    const res = await fetch("/api/state", { headers: { "X-Aegis-Token": getToken() } });
    if (!res.ok) {
      document.getElementById("chainBadge").textContent = "Auth Required (open URL with ?token=...)";
      document.getElementById("chainBadge").className = "badge b-err";
      return;
    }
    const data = await res.json();
    document.getElementById("stTotal").textContent = data.integrity.count;
    document.getElementById("stDeny").textContent = data.entries.filter(e => e.decision === "DENY").length;
    const pending = data.approvals.filter(a => a.status === "PENDING");
    document.getElementById("stPending").textContent = pending.length;
    document.getElementById("stChain").textContent = data.integrity.ok ? "VERIFIED" : "BROKEN";
    const badge = document.getElementById("chainBadge");
    badge.textContent = data.integrity.ok ? "SHA-256 Chain Verified" : ("TAMPERED @ #" + data.integrity.brokenAtSeq);
    badge.className = "badge " + (data.integrity.ok ? "b-ok" : "b-err");

    const apvBody = document.getElementById("apvBody");
    apvBody.replaceChildren();
    for (const t of pending) {
      const tr = document.createElement("tr");
      tr.appendChild(el("td", t.id));
      tr.appendChild(el("td", t.env + " / " + t.protocol));
      tr.appendChild(el("td", t.ruleId));
      const tdStmt = document.createElement("td");
      tdStmt.appendChild(el("code", t.statement));
      tr.appendChild(tdStmt);
      const tdAct = document.createElement("td");
      const b1 = el("button", "Approve", "btn-ok");
      b1.onclick = () => decideTicket(t.id, "approve");
      const b2 = el("button", "Reject", "btn-err");
      b2.onclick = () => decideTicket(t.id, "reject");
      tdAct.append(b1, b2);
      tr.appendChild(tdAct);
      apvBody.appendChild(tr);
    }

    const auditBody = document.getElementById("auditBody");
    auditBody.replaceChildren();
    for (const e of [...data.entries].reverse()) {
      const tr = document.createElement("tr");
      tr.appendChild(el("td", e.seq));
      tr.appendChild(el("td", e.ts.slice(11, 19)));
      tr.appendChild(el("td", e.env + "/" + e.protocol));
      const tdDec = document.createElement("td");
      const cls = e.decision === "ALLOW" ? "b-ok" : e.decision === "DENY" ? "b-err" : "b-warn";
      tdDec.appendChild(el("span", e.decision, "badge " + cls));
      tr.appendChild(tdDec);
      tr.appendChild(el("td", e.ruleId));
      const tdS = document.createElement("td");
      tdS.appendChild(el("code", e.statement));
      tr.appendChild(tdS);
      tr.appendChild(el("td", e.entryHash.slice(0, 10)));
      auditBody.appendChild(tr);
    }
  }

  refresh();
  setInterval(refresh, 1500);
</script>
</body>
</html>`;
}

export function startDashboardServer(opts: {
  host?: string;
  port?: number;
  adminToken?: string;
  auditPath?: string;
  approvalsPath?: string;
} = {}): Promise<{ server: http.Server; port: number; adminToken: string; url: string }> {
  const bindHost = opts.host || "127.0.0.1";
  const requestedPort = opts.port ?? 17890;
  const adminToken = opts.adminToken || process.env.AEGIS_ADMIN_TOKEN || crypto.randomBytes(24).toString("hex");
  const baseDir = path.join(os.homedir(), ".aegis-mcp");
  const auditPath = opts.auditPath || process.env.AEGIS_AUDIT_PATH || path.join(baseDir, "audit.jsonl");
  const approvalsPath = opts.approvalsPath || process.env.AEGIS_APPROVALS_PATH || path.join(baseDir, "approvals.json");

  const ledger = new AuditLedger(auditPath);
  const approvals = new ApprovalManager(approvalsPath);
  let actualPort = requestedPort;

  const setSecurityHeaders = (res: http.ServerResponse) => {
    res.setHeader(
      "Content-Security-Policy",
      "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'",
    );
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Referrer-Policy", "no-referrer");
    res.setHeader("Cache-Control", "no-store");
  };

  const verifyAuth = (req: http.IncomingMessage): boolean => {
    const hdrTok =
      (typeof req.headers["x-aegis-token"] === "string" ? req.headers["x-aegis-token"] : "") ||
      (typeof req.headers.authorization === "string" && req.headers.authorization.startsWith("Bearer ")
        ? req.headers.authorization.slice(7).trim()
        : "");
    return Boolean(hdrTok) && timingSafeTokenMatch(hdrTok, adminToken);
  };

  const server = http.createServer(async (req, res) => {
    setSecurityHeaders(res);

    // Defend against DNS Rebinding attacks on loopback
    if (!isAllowedHostHeader(req.headers.host, bindHost, actualPort)) {
      res.writeHead(403, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Forbidden Host header (DNS rebinding guard)" }));
      return;
    }

    const parsedUrl = new URL(req.url || "/", `http://${bindHost}:${actualPort}`);
    const pathname = parsedUrl.pathname;

    if (req.method === "GET" && pathname === "/") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(renderDashboardHtml());
      return;
    }

    // All /api/* endpoints require constant-time Admin Token verification
    if (!verifyAuth(req)) {
      res.writeHead(401, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Unauthorized: missing or invalid admin token" }));
      return;
    }

    if (req.method === "GET" && pathname === "/api/state") {
      const integrity = ledger.verifyIntegrity();
      const entries = ledger.tail(50);
      const list = approvals.list(50);
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ integrity, entries, approvals: list }));
      return;
    }

    const apvMatch = pathname.match(/^\/api\/approvals\/(apv_[0-9a-f]+)\/(approve|reject)$/);
    if (req.method === "POST" && apvMatch) {
      const ct = String(req.headers["content-type"] || "").toLowerCase();
      if (!ct.includes("application/json")) {
        res.writeHead(415, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Content-Type must be application/json" }));
        return;
      }
      try {
        const body = await readJsonBody(req);
        const ticket = approvals.decide(
          apvMatch[1],
          apvMatch[2] === "approve" ? "APPROVED" : "REJECTED",
          typeof body.by === "string" && body.by.trim() ? body.by.trim().slice(0, 64) : "web-console",
        );
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: true, ticket }));
      } catch (err) {
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: false, error: err instanceof Error ? err.message : String(err) }));
      }
      return;
    }

    res.writeHead(404, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "Not found" }));
  });

  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(requestedPort, bindHost, () => {
      const addr = server.address();
      actualPort = typeof addr === "object" && addr ? addr.port : requestedPort;
      const url = `http://${bindHost}:${actualPort}/?token=${adminToken}`;
      resolve({ server, port: actualPort, adminToken, url });
    });
  });
}
