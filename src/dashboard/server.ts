import crypto from "node:crypto";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { ApprovalManager } from "../approval/manager.js";
import { AuditLedger } from "../audit/ledger.js";
import { evaluateWithKernelAsync } from "../kernel/bridge.js";
import { PolicyStore } from "../policy/loader.js";
import type { FirewallProtocol } from "../policy/types.js";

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

function renderDarkErrorHtml(status: number, title: string, detail: string): string {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"/><title>${status} — AegisMCP</title>
<style>:root{color-scheme:dark}body{margin:0;min-height:100vh;display:grid;place-items:center;background:#070a10;color:#e6edf3;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}.box{background:#0f1520;border:1px solid #1e293b;border-radius:12px;padding:28px 32px;max-width:460px}h1{margin:0 0 8px;font-size:18px;color:#ff7b72}p{margin:0;font-size:13px;color:#8b949e;line-height:1.5}</style>
</head><body><div class="box"><h1>${status} · ${title}</h1><p>${detail}</p></div></body></html>`;
}

function renderDashboardHtml(): string {
  // Zero innerHTML with untrusted data: all dynamic fields use DOM textContent to prevent Stored XSS.
  return `<!doctype html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<meta name="color-scheme" content="dark" />
<title>AegisMCP — Zero-Trust Security Console</title>
<style>
  :root {
    color-scheme: dark;
    --bg: #070a10;
    --bg-elev: #0d131f;
    --card: #111827;
    --card-hover: #162033;
    --input-bg: #090d16;
    --border: #1e293b;
    --border-strong: #334155;
    --fg: #e6edf3;
    --muted: #8b949e;
    --ok: #2ea043;
    --ok-fg: #56d364;
    --warn: #d29922;
    --warn-fg: #e3b341;
    --err: #da3633;
    --err-fg: #ff7b72;
    --accent: #3b82f6;
    --accent-fg: #60a5fa;
  }
  * { box-sizing: border-box; }
  ::-webkit-scrollbar { width: 8px; height: 8px; }
  ::-webkit-scrollbar-track { background: var(--bg); }
  ::-webkit-scrollbar-thumb { background: #1f2937; border-radius: 4px; }
  ::-webkit-scrollbar-thumb:hover { background: #374151; }
  html, body {
    margin: 0;
    min-height: 100vh;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, sans-serif;
    background: radial-gradient(circle at 15% 0%, #10192c 0%, var(--bg) 55%);
    color: var(--fg);
  }
  .shell { max-width: 1280px; margin: 0 auto; padding: 24px; }
  header {
    display: flex; flex-wrap: wrap; gap: 12px; justify-content: space-between; align-items: center;
    margin-bottom: 20px; background: rgba(17, 24, 39, 0.78); border: 1px solid var(--border);
    border-radius: 12px; padding: 14px 18px; backdrop-filter: blur(10px);
  }
  .brand { display: flex; align-items: center; gap: 10px; }
  .dot { width: 9px; height: 9px; border-radius: 50%; background: var(--ok-fg); box-shadow: 0 0 10px var(--ok-fg); }
  h1 { font-size: 16px; font-weight: 600; margin: 0; letter-spacing: -0.01em; }
  .sub { font-size: 12px; color: var(--muted); margin-left: 6px; }
  .hdr-right { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 12px; margin-bottom: 18px; }
  .stat {
    background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px;
    transition: border-color 0.15s;
  }
  .stat:hover { border-color: var(--border-strong); }
  .stat-label { font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }
  .stat-val { font-size: 24px; font-weight: 700; margin-top: 6px; font-variant-numeric: tabular-nums; }
  .panel { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 16px 18px; margin-bottom: 18px; }
  .panel-hdr { display: flex; flex-wrap: wrap; gap: 10px; justify-content: space-between; align-items: center; margin-bottom: 12px; }
  h2 { font-size: 14px; font-weight: 600; margin: 0; color: var(--fg); }
  input, select {
    background: var(--input-bg); color: var(--fg); border: 1px solid var(--border);
    border-radius: 7px; padding: 7px 11px; font-size: 12.5px; outline: none;
  }
  input:focus, select:focus { border-color: var(--accent); box-shadow: 0 0 0 2px rgba(59, 130, 246, 0.2); }
  table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
  th, td { text-align: left; padding: 9px 10px; border-bottom: 1px solid var(--border); vertical-align: middle; }
  tbody tr:hover { background: var(--card-hover); }
  th { color: var(--muted); font-weight: 600; font-size: 11px; text-transform: uppercase; letter-spacing: 0.04em; }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; word-break: break-all; color: #cbd5e1; }
  button {
    cursor: pointer; border: 1px solid var(--border-strong); border-radius: 7px;
    padding: 6px 12px; font-size: 12px; font-weight: 600; background: #1e293b; color: var(--fg);
    transition: filter 0.15s, border-color 0.15s;
  }
  button:hover { filter: brightness(1.14); }
  .btn-ok { background: var(--ok); border-color: var(--ok); color: #fff; margin-right: 6px; }
  .btn-err { background: var(--err); border-color: var(--err); color: #fff; }
  .btn-accent { background: var(--accent); border-color: var(--accent); color: #fff; }
  .btn-pill { padding: 4px 10px; font-size: 11.5px; border-radius: 999px; background: var(--input-bg); color: var(--muted); }
  .btn-pill.active { background: rgba(59, 130, 246, 0.18); border-color: var(--accent); color: var(--accent-fg); }
  .badge { display: inline-flex; align-items: center; gap: 5px; padding: 3px 9px; border-radius: 999px; font-size: 11px; font-weight: 600; }
  .b-ok { background: rgba(46, 160, 67, 0.18); color: var(--ok-fg); border: 1px solid rgba(46, 160, 67, 0.35); }
  .b-err { background: rgba(248, 81, 73, 0.18); color: var(--err-fg); border: 1px solid rgba(248, 81, 73, 0.35); }
  .b-warn { background: rgba(210, 153, 34, 0.18); color: var(--warn-fg); border: 1px solid rgba(210, 153, 34, 0.35); }
  .b-info { background: rgba(59, 130, 246, 0.16); color: var(--accent-fg); border: 1px solid rgba(59, 130, 246, 0.35); }
  .sandbox-row { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
  .sandbox-input { flex: 1; min-width: 260px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
  .sandbox-out {
    margin-top: 10px; padding: 10px 12px; border-radius: 8px; background: var(--input-bg);
    border: 1px solid var(--border); font-size: 12px; display: none;
  }
  .auth-bar {
    display: none; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 10px;
    background: rgba(218, 54, 51, 0.12); border: 1px solid rgba(248, 81, 73, 0.4);
    border-radius: 10px; padding: 12px 16px; margin-bottom: 18px;
  }
  .empty-row { color: var(--muted); font-size: 12.5px; text-align: center; padding: 18px !important; }
  #toastBox { position: fixed; right: 20px; bottom: 20px; display: flex; flex-direction: column; gap: 8px; z-index: 999; }
  .toast {
    background: #161f30; border: 1px solid var(--border-strong); color: var(--fg);
    padding: 10px 14px; border-radius: 8px; font-size: 12.5px; box-shadow: 0 8px 24px rgba(0,0,0,0.55);
  }
</style>
</head>
<body>
  <div class="shell">
    <header>
      <div class="brand">
        <span id="liveDot" class="dot"></span>
        <h1>AegisMCP Security Console</h1>
        <span id="policyMeta" class="sub">Zero-Trust Runtime Guardrail</span>
      </div>
      <div class="hdr-right">
        <input id="approverInput" type="text" value="sre-console" title="Approver identity recorded in audit trail" style="width:130px" placeholder="Approver ID" />
        <button id="pauseBtn" type="button">Live 1.5s</button>
        <div id="chainBadge" class="badge b-info">Checking Ledger...</div>
      </div>
    </header>

    <div id="authBar" class="auth-bar">
      <div style="font-size:13px;color:#ff7b72;font-weight:600">Console Locked — Enter Admin Token from terminal output:</div>
      <div style="display:flex;gap:8px;align-items:center">
        <input id="tokenInput" type="password" placeholder="Paste X-Aegis-Token..." style="width:260px" />
        <button id="unlockBtn" class="btn-accent" type="button">Unlock</button>
      </div>
    </div>

    <div class="grid">
      <div class="stat"><div class="stat-label">Audit Entries (O(1))</div><div id="stTotal" class="stat-val">-</div></div>
      <div class="stat"><div class="stat-label">Blocked Attacks (DENY)</div><div id="stDeny" class="stat-val" style="color:var(--err-fg)">-</div></div>
      <div class="stat"><div class="stat-label">Pending Approvals</div><div id="stPending" class="stat-val" style="color:var(--warn-fg)">-</div></div>
      <div class="stat"><div class="stat-label">Hash Chain &amp; Policy</div><div id="stChain" class="stat-val" style="color:var(--ok-fg)">-</div></div>
    </div>

    <div class="panel">
      <div class="panel-hdr">
        <h2>Pending Human Approvals (Hold-and-Resume Queue)</h2>
        <span id="apvCountBadge" class="badge b-info">0 pending</span>
      </div>
      <table>
        <thead><tr><th>Ticket</th><th>Env / Proto</th><th>Rule</th><th>Redacted Statement</th><th>Action</th></tr></thead>
        <tbody id="apvBody"></tbody>
      </table>
    </div>

    <div class="panel">
      <div class="panel-hdr">
        <h2>Policy Kernel Dry-Run Sandbox (Non-Mutating Testbench)</h2>
        <span class="sub">Test SQL, MongoDB, Redis, Filesystem, or Shell guardrails directly against the native Rust kernel</span>
      </div>
      <div class="sandbox-row">
        <select id="sbEnv"><option value="prod">env: prod</option><option value="test">env: test</option><option value="dev">env: dev</option></select>
        <select id="sbProto"><option value="sql">sql</option><option value="mongo">mongo</option><option value="redis">redis</option><option value="fs">fs</option><option value="shell">shell</option></select>
        <input id="sbStmt" class="sandbox-input" type="text" value="DELETE FROM users WHERE id = 5 OR 1=1" placeholder="Enter SQL, Mongo, or Redis statement..." />
        <button id="sbRunBtn" class="btn-accent" type="button">Evaluate Kernel</button>
      </div>
      <div id="sbOut" class="sandbox-out"></div>
    </div>

    <div class="panel">
      <div class="panel-hdr">
        <h2>Recent Tamper-Evident Audit Ledger</h2>
        <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center">
          <button class="btn-pill active" data-filter="ALL" type="button">ALL</button>
          <button class="btn-pill" data-filter="DENY" type="button">DENY</button>
          <button class="btn-pill" data-filter="REQUIRE_APPROVAL" type="button">APPROVAL</button>
          <button class="btn-pill" data-filter="ALLOW" type="button">ALLOW</button>
          <input id="searchBox" type="text" placeholder="Filter rule / statement..." style="width:190px;margin-left:4px" />
        </div>
      </div>
      <table>
        <thead><tr><th>#</th><th>UTC Time</th><th>Env</th><th>Decision</th><th>Rule</th><th>Statement</th><th>SHA-256</th></tr></thead>
        <tbody id="auditBody"></tbody>
      </table>
    </div>
  </div>
  <div id="toastBox"></div>

<script>
  const params = new URLSearchParams(location.search);
  const urlTok = params.get("token");
  if (urlTok) {
    sessionStorage.setItem("aegis_token", urlTok);
    history.replaceState({}, "", location.pathname);
  }
  const getToken = () => sessionStorage.getItem("aegis_token") || "";
  let activeFilter = "ALL";
  let paused = false;
  let lastData = null;

  function toast(msg, isErr) {
    const box = document.getElementById("toastBox");
    const t = document.createElement("div");
    t.className = "toast";
    t.style.borderColor = isErr ? "#f85149" : "#2ea043";
    t.textContent = msg;
    box.appendChild(t);
    setTimeout(() => t.remove(), 3400);
  }

  function el(tag, text, cls) {
    const n = document.createElement(tag);
    if (text !== undefined) n.textContent = String(text);
    if (cls) n.className = cls;
    return n;
  }

  document.getElementById("unlockBtn").onclick = () => {
    const v = document.getElementById("tokenInput").value.trim();
    if (v) {
      sessionStorage.setItem("aegis_token", v);
      document.getElementById("tokenInput").value = "";
      refresh();
    }
  };

  document.getElementById("pauseBtn").onclick = (ev) => {
    paused = !paused;
    ev.target.textContent = paused ? "Paused" : "Live 1.5s";
    document.getElementById("liveDot").style.background = paused ? "#e3b341" : "#56d364";
  };

  for (const btn of document.querySelectorAll(".btn-pill")) {
    btn.onclick = () => {
      for (const b of document.querySelectorAll(".btn-pill")) b.classList.remove("active");
      btn.classList.add("active");
      activeFilter = btn.dataset.filter || "ALL";
      if (lastData) renderTables(lastData);
    };
  }
  document.getElementById("searchBox").oninput = () => { if (lastData) renderTables(lastData); };

  document.getElementById("sbRunBtn").onclick = async () => {
    const env = document.getElementById("sbEnv").value;
    const protocol = document.getElementById("sbProto").value;
    const statement = document.getElementById("sbStmt").value;
    const out = document.getElementById("sbOut");
    const res = await fetch("/api/evaluate", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Aegis-Token": getToken() },
      body: JSON.stringify({ env, protocol, statement })
    });
    out.style.display = "block";
    out.replaceChildren();
    if (!res.ok) {
      out.appendChild(el("span", "Evaluation failed: " + (await res.text()), "badge b-err"));
      return;
    }
    const d = await res.json();
    const cls = d.decision === "ALLOW" ? "b-ok" : d.decision === "DENY" ? "b-err" : "b-warn";
    out.appendChild(el("span", d.decision, "badge " + cls));
    out.appendChild(el("span", "  " + d.ruleId + " · kernel=" + d.kernel + " · " + d.evalMs + "ms — " + d.reason));
  };

  async function decideTicket(id, action) {
    const by = document.getElementById("approverInput").value.trim() || "web-console";
    const res = await fetch("/api/approvals/" + encodeURIComponent(id) + "/" + action, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Aegis-Token": getToken() },
      body: JSON.stringify({ by })
    });
    if (!res.ok) {
      toast("Action failed: " + (await res.text()), true);
    } else {
      toast("Ticket " + id + " " + (action === "approve" ? "APPROVED" : "REJECTED") + " by " + by, false);
    }
    await refresh();
  }

  function renderTables(data) {
    const pending = data.approvals.filter(a => a.status === "PENDING");
    document.getElementById("apvCountBadge").textContent = pending.length + " pending";
    const apvBody = document.getElementById("apvBody");
    apvBody.replaceChildren();
    if (pending.length === 0) {
      const tr = document.createElement("tr");
      const td = el("td", "No pending human approvals — all agent operations within deterministic guardrails.", "empty-row");
      td.colSpan = 5;
      tr.appendChild(td);
      apvBody.appendChild(tr);
    } else {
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
    }

    const q = document.getElementById("searchBox").value.trim().toLowerCase();
    const filtered = [...data.entries].reverse().filter(e => {
      if (activeFilter !== "ALL" && e.decision !== activeFilter) return false;
      if (!q) return true;
      return (e.ruleId + " " + e.env + " " + e.protocol + " " + e.statement).toLowerCase().includes(q);
    });

    const auditBody = document.getElementById("auditBody");
    auditBody.replaceChildren();
    if (filtered.length === 0) {
      const tr = document.createElement("tr");
      const td = el("td", "No matching audit entries.", "empty-row");
      td.colSpan = 7;
      tr.appendChild(td);
      auditBody.appendChild(tr);
    } else {
      for (const e of filtered) {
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
  }

  async function refresh() {
    const res = await fetch("/api/state", { headers: { "X-Aegis-Token": getToken() } });
    if (!res.ok) {
      document.getElementById("authBar").style.display = "flex";
      document.getElementById("chainBadge").textContent = "Locked (Token Required)";
      document.getElementById("chainBadge").className = "badge b-err";
      return;
    }
    document.getElementById("authBar").style.display = "none";
    const data = await res.json();
    lastData = data;
    document.getElementById("stTotal").textContent = data.integrity.count;
    document.getElementById("stDeny").textContent = data.entries.filter(e => e.decision === "DENY").length;
    const pending = data.approvals.filter(a => a.status === "PENDING");
    document.getElementById("stPending").textContent = pending.length;
    document.getElementById("stChain").textContent = data.integrity.ok ? "VERIFIED" : "BROKEN";
    if (data.policy) {
      document.getElementById("policyMeta").textContent =
        data.policy.policyName + " · envs: " + data.policy.environments.join(", ") + " · unknownTools: " + data.policy.unknownToolPolicy;
      const sbEnv = document.getElementById("sbEnv");
      if (Array.isArray(data.policy.environments) && data.policy.environments.length > 0) {
        const cur = sbEnv.value;
        const existing = Array.from(sbEnv.options).map(o => o.value).join(",");
        const nextList = data.policy.environments.join(",");
        if (existing !== nextList) {
          sbEnv.replaceChildren();
          for (const envName of data.policy.environments) {
            const opt = document.createElement("option");
            opt.value = envName;
            opt.textContent = "env: " + envName;
            sbEnv.appendChild(opt);
          }
          if (data.policy.environments.includes(cur)) sbEnv.value = cur;
        }
      }
    }
    const badge = document.getElementById("chainBadge");
    badge.textContent = data.integrity.ok ? "SHA-256 Chain Verified" : ("TAMPERED @ #" + data.integrity.brokenAtSeq);
    badge.className = "badge " + (data.integrity.ok ? "b-ok" : "b-err");
    renderTables(data);
  }

  refresh();
  setInterval(() => { if (!paused) refresh(); }, 1500);
</script>
</body>
</html>`;
}

export function startDashboardServer(opts: {
  host?: string;
  port?: number;
  adminToken?: string;
  policyPath?: string;
  auditPath?: string;
  approvalsPath?: string;
  kernelBinPath?: string;
} = {}): Promise<{ server: http.Server; port: number; adminToken: string; url: string }> {
  const bindHost = opts.host || "127.0.0.1";
  const requestedPort = opts.port ?? 17890;
  const adminToken = opts.adminToken || process.env.AEGIS_ADMIN_TOKEN || crypto.randomBytes(24).toString("hex");
  const baseDir = path.join(os.homedir(), ".aegis-mcp");
  const auditPath = opts.auditPath || process.env.AEGIS_AUDIT_PATH || path.join(baseDir, "audit.jsonl");
  const approvalsPath = opts.approvalsPath || process.env.AEGIS_APPROVALS_PATH || path.join(baseDir, "approvals.json");

  const policyStore = new PolicyStore(opts.policyPath);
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

  const wantsHtml = (req: http.IncomingMessage): boolean =>
    typeof req.headers.accept === "string" && req.headers.accept.includes("text/html");

  const server = http.createServer(async (req, res) => {
    setSecurityHeaders(res);

    // Defend against DNS Rebinding attacks on loopback
    if (!isAllowedHostHeader(req.headers.host, bindHost, actualPort)) {
      if (wantsHtml(req)) {
        res.writeHead(403, { "Content-Type": "text/html; charset=utf-8" });
        res.end(renderDarkErrorHtml(403, "Forbidden Host Header", "Blocked by AegisMCP DNS-rebinding loopback guard."));
      } else {
        res.writeHead(403, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Forbidden Host header (DNS rebinding guard)" }));
      }
      return;
    }

    const parsedUrl = new URL(req.url || "/", `http://${bindHost}:${actualPort}`);
    const pathname = parsedUrl.pathname;

    if (req.method === "GET" && pathname === "/") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(renderDashboardHtml());
      return;
    }

    // All /api/* and non-root endpoints require constant-time Admin Token verification
    if (!verifyAuth(req)) {
      if (wantsHtml(req) && !pathname.startsWith("/api/")) {
        res.writeHead(401, { "Content-Type": "text/html; charset=utf-8" });
        res.end(renderDarkErrorHtml(401, "Authentication Required", "Open / and enter your Admin Token to unlock the console."));
      } else {
        res.writeHead(401, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Unauthorized: missing or invalid admin token" }));
      }
      return;
    }

    if (req.method === "GET" && pathname === "/api/state") {
      const policy = policyStore.get();
      const integrity = ledger.verifyIntegrity();
      const entries = ledger.tail(50);
      const list = approvals.list(50);
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          integrity,
          entries,
          approvals: list,
          policy: {
            policyName: policy.policyName,
            environments: Object.keys(policy.environments),
            unknownToolPolicy: policy.unknownToolPolicy || "allow_readonly",
          },
        }),
      );
      return;
    }

    if (req.method === "POST" && pathname === "/api/evaluate") {
      const ct = String(req.headers["content-type"] || "").toLowerCase();
      if (!ct.includes("application/json")) {
        res.writeHead(415, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Content-Type must be application/json" }));
        return;
      }
      try {
        const body = await readJsonBody(req);
        const policy = policyStore.get();
        const t0 = performance.now();
        const decision = await evaluateWithKernelAsync(
          {
            env: String(body.env ?? ""),
            protocol: String(body.protocol ?? "sql") as FirewallProtocol,
            statement: String(body.statement ?? ""),
            actor: "console-sandbox",
          },
          policy,
          opts.kernelBinPath,
        );
        const evalMs = Number((performance.now() - t0).toFixed(2));
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ...decision, evalMs }));
      } catch (err) {
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: err instanceof Error ? err.message : String(err) }));
      }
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

    if (wantsHtml(req)) {
      res.writeHead(404, { "Content-Type": "text/html; charset=utf-8" });
      res.end(renderDarkErrorHtml(404, "Page Not Found", "Return to / to view the AegisMCP Zero-Trust Security Console."));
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
