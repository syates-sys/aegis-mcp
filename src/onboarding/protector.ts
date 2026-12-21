import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { FirewallProtocol } from "../policy/types.js";

export interface ProtectedServerChange {
  serverName: string;
  protocol: FirewallProtocol;
  env?: string;
  envReason?: string;
  action: "wrapped" | "unwrapped" | "skipped";
  reason?: string;
}

export interface ConfigProtectResult {
  clientName: string;
  configPath: string;
  backupPath?: string;
  modified: boolean;
  dryRun: boolean;
  changes: ProtectedServerChange[];
}

const AEGIS_PKG_TOKENS = new Set(["@syates-sys/aegis-mcp", "aegis-mcp", "aegis"]);

export function discoverDefaultMcpConfigPaths(
  homedir = os.homedir(),
  cwd = process.cwd(),
  platform = process.platform,
): Array<{ clientName: string; configPath: string }> {
  const codexHome = process.env.CODEX_HOME ? path.resolve(process.env.CODEX_HOME) : path.join(homedir, ".codex");
  const candidates: Array<{ clientName: string; configPath: string }> = [
    { clientName: "OpenAI Codex (Workspace)", configPath: path.join(cwd, ".codex", "config.toml") },
    { clientName: "OpenAI Codex (Global)", configPath: path.join(codexHome, "config.toml") },
    { clientName: "Cursor (Workspace)", configPath: path.join(cwd, ".cursor", "mcp.json") },
    { clientName: "Cursor (Global)", configPath: path.join(homedir, ".cursor", "mcp.json") },
    { clientName: "Claude Code", configPath: path.join(homedir, ".claude.json") },
    { clientName: "Windsurf", configPath: path.join(homedir, ".codeium", "windsurf", "mcp_config.json") },
  ];

  if (platform === "darwin") {
    candidates.push(
      {
        clientName: "Claude Desktop",
        configPath: path.join(homedir, "Library", "Application Support", "Claude", "claude_desktop_config.json"),
      },
      {
        clientName: "Cline (VS Code)",
        configPath: path.join(
          homedir,
          "Library",
          "Application Support",
          "Code",
          "User",
          "globalStorage",
          "saoudrizwan.claude-dev",
          "settings",
          "cline_mcp_settings.json",
        ),
      },
    );
  } else if (platform === "win32") {
    const appData = process.env.APPDATA || path.join(homedir, "AppData", "Roaming");
    candidates.push(
      { clientName: "Claude Desktop", configPath: path.join(appData, "Claude", "claude_desktop_config.json") },
      {
        clientName: "Cline (VS Code)",
        configPath: path.join(appData, "Code", "User", "globalStorage", "saoudrizwan.claude-dev", "settings", "cline_mcp_settings.json"),
      },
    );
  } else {
    candidates.push(
      { clientName: "Claude Desktop", configPath: path.join(homedir, ".config", "Claude", "claude_desktop_config.json") },
      {
        clientName: "Cline (VS Code)",
        configPath: path.join(
          homedir,
          ".config",
          "Code",
          "User",
          "globalStorage",
          "saoudrizwan.claude-dev",
          "settings",
          "cline_mcp_settings.json",
        ),
      },
    );
  }

  return candidates.filter((c) => fs.existsSync(c.configPath));
}

export function inferDownstreamProtocol(serverName: string, command: string, args: string[]): FirewallProtocol {
  const haystack = `${serverName} ${command} ${args.join(" ")}`.toLowerCase();
  if (/(?:mongo|mongodb|mongoose)/.test(haystack)) return "mongo";
  if (/(?:redis|upstash|valkey|kv)/.test(haystack)) return "redis";
  if (/(?:filesystem|server-fs|file-system|files|\bfs\b)/.test(haystack)) return "fs";
  if (/(?:shell|bash|terminal|zsh|cmd|command|exec)/.test(haystack) && !/(?:postgres|mysql|sqlite)/.test(haystack)) {
    return "shell";
  }
  return "sql";
}

function isStrictLoopbackHost(rawHost: string): boolean {
  let h = rawHost.trim().toLowerCase();
  if (h.startsWith("[") && h.endsWith("]")) {
    h = h.slice(1, -1);
  }
  h = h.replace(/\.$/, "");
  if (!h) return false;
  if (h === "localhost" || h === "::1" || h === "0:0:0:0:0:0:0:1") {
    return true;
  }
  const ipv4 = h.match(/^127\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4) {
    return Number(ipv4[1]) <= 255 && Number(ipv4[2]) <= 255 && Number(ipv4[3]) <= 255;
  }
  return false;
}

function extractHostnameFromEndpoint(endpoint: string): string | null {
  const trimmed = endpoint.trim();
  if (!trimmed) return null;
  if (trimmed.startsWith("[")) {
    const close = trimmed.indexOf("]");
    if (close === -1) return null;
    return trimmed.slice(1, close).toLowerCase();
  }
  const colonCount = (trimmed.match(/:/g) || []).length;
  if (colonCount > 1) {
    // Unbracketed IPv6 literal such as `::1`
    return trimmed.toLowerCase();
  }
  const hostPart = colonCount === 1 ? trimmed.slice(0, trimmed.indexOf(":")) : trimmed;
  return hostPart.trim().toLowerCase() || null;
}

function inspectUriHosts(text: string, localReasons: string[], remoteHosts: string[]): void {
  const uriRe = /\b([a-zA-Z][a-zA-Z0-9+.-]*):\/\/([^\s"'`]+)/g;
  let m: RegExpExecArray | null;
  while ((m = uriRe.exec(text)) !== null) {
    const scheme = m[1].toLowerCase();
    if (scheme === "file") continue;
    const rest = m[2];
    const authorityEnd = rest.search(/[/?#]/);
    const authority = authorityEnd === -1 ? rest : rest.slice(0, authorityEnd);
    // Strip `<userinfo>@` using the LAST `@` to defeat `postgresql://localhost:pw@prod.rds.amazonaws.com/db` spoofing!
    const atIdx = authority.lastIndexOf("@");
    const hostListRaw = atIdx === -1 ? authority : authority.slice(atIdx + 1);

    if (scheme.endsWith("+srv")) {
      remoteHosts.push(hostListRaw || `${scheme}://`);
      continue;
    }

    const endpoints = hostListRaw.split(",").map((s) => s.trim()).filter(Boolean);
    if (endpoints.length === 0) {
      if (scheme === "sqlite") {
        localReasons.push("Local SQLite URI");
      }
      continue;
    }
    for (const ep of endpoints) {
      if (ep.startsWith("/") || ep.startsWith("%2f") || ep.startsWith("%2F")) {
        localReasons.push("Local Unix domain socket");
        continue;
      }
      const host = extractHostnameFromEndpoint(ep);
      if (!host) continue;
      if (isStrictLoopbackHost(host)) {
        localReasons.push(`Loopback host (${host})`);
      } else {
        remoteHosts.push(host);
      }
    }
  }
}

function inspectKeyValueDsnHosts(text: string, localReasons: string[], remoteHosts: string[]): void {
  // Matches libpq / ODBC / ADO.NET connection strings: `host=prod.rds.amazonaws.com`, `Server=tcp:prod.database.windows.net,1433`, `Data Source=10.0.1.5`
  const kvRe = /(?:^|[;\s])(?:host|hostname|server|data\s+source|addr|address)\s*=\s*([^;\s"']+)/gi;
  let m: RegExpExecArray | null;
  while ((m = kvRe.exec(text)) !== null) {
    let rawVal = m[1].trim().replace(/^tcp:/i, "");
    const commaPort = rawVal.indexOf(",");
    if (commaPort !== -1) rawVal = rawVal.slice(0, commaPort);
    if (!rawVal) continue;
    if (rawVal.startsWith("/")) {
      localReasons.push("Local Unix domain socket");
      continue;
    }
    if (/\.(?:sqlite|sqlite3|db)$/i.test(rawVal) || rawVal === ":memory:") {
      localReasons.push("Local SQLite DSN");
      continue;
    }
    const host = extractHostnameFromEndpoint(rawVal);
    if (!host) continue;
    if (isStrictLoopbackHost(host)) {
      localReasons.push(`Loopback DSN host (${host})`);
    } else {
      remoteHosts.push(host);
    }
  }
}

const HOST_ENV_KEYS = new Set([
  "pghost",
  "mysql_host",
  "mariadb_host",
  "db_host",
  "database_host",
  "redis_host",
  "mongo_host",
  "mongodb_host",
  "clickhouse_host",
  "host",
]);

const URL_ENV_KEYS = new Set([
  "database_url",
  "postgres_url",
  "postgresql_url",
  "mysql_url",
  "redis_url",
  "mongo_url",
  "mongodb_uri",
  "mongo_uri",
  "supabase_url",
  "neon_database_url",
  "upstash_redis_rest_url",
  "connection_string",
  "dsn",
]);

/**
 * Deterministic Zero-Trust Environment Classifier (`aegis protect` auto-detection):
 * - Any remote/non-loopback host, cloud DB domain, VPC IP, or explicit `prod` server identifier -> `"prod"` (`strict_read_only`).
 * - Explicit `test` / `staging` / `qa` server identifier (with no remote prod override) -> `"test"` (`guarded_crud`, `blockDdl: true`).
 * - Verified loopback (`localhost`, `127.0.0.1`, `[::1]`), local SQLite file, or local workspace `fs`/`shell` server -> `"dev"` (`guarded_crud`, `blockDdl: false`).
 * - Ambiguous/opaque database server with hidden target host -> fails closed to `"prod"`.
 */
export function inferTargetEnvironment(
  serverName: string,
  command: string,
  args: string[],
  envVars: Record<string, string> = {},
  protocol?: FirewallProtocol,
): { env: "dev" | "test" | "prod"; envReason: string } {
  const proto = protocol ?? inferDownstreamProtocol(serverName, command, args);
  const localReasons: string[] = [];
  const remoteHosts: string[] = [];

  // 1. Inspect CLI args for URIs, key=value DSNs, `--host` / `-h`, SSH jumps, and local SQLite files
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    inspectUriHosts(arg, localReasons, remoteHosts);
    inspectKeyValueDsnHosts(arg, localReasons, remoteHosts);

    const attachedShortHost = arg.match(/^-h([a-zA-Z0-9[._:-]+)$/);
    if (attachedShortHost) {
      const h = extractHostnameFromEndpoint(attachedShortHost[1]);
      if (h) {
        if (isStrictLoopbackHost(h)) localReasons.push(`Loopback host (${h})`);
        else remoteHosts.push(h);
      }
      continue;
    }

    const hostEq = arg.match(/^--(?:host|hostname|db-host)=(.+)$/i);
    if (hostEq) {
      const val = hostEq[1].trim();
      if (val.startsWith("/")) localReasons.push("Local Unix domain socket");
      else {
        const h = extractHostnameFromEndpoint(val);
        if (h) (isStrictLoopbackHost(h) ? localReasons : remoteHosts).push(isStrictLoopbackHost(h) ? `Loopback host (${h})` : h);
      }
      continue;
    }
    if (/^(?:--host|--hostname|--db-host|-h)$/i.test(arg) && i + 1 < args.length) {
      const val = args[i + 1].trim();
      if (val && !val.startsWith("-")) {
        if (val.startsWith("/")) localReasons.push("Local Unix domain socket");
        else {
          const h = extractHostnameFromEndpoint(val);
          if (h) (isStrictLoopbackHost(h) ? localReasons : remoteHosts).push(isStrictLoopbackHost(h) ? `Loopback host (${h})` : h);
        }
      }
    }
    if (
      proto === "sql" &&
      (arg === ":memory:" || /\.(?:sqlite|sqlite3|db)$/i.test(arg.trim())) &&
      !/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(arg)
    ) {
      localReasons.push("Local SQLite database file");
    }
  }

  // 2. Inspect server `env` block (never logging secret values)
  for (const [rawKey, rawVal] of Object.entries(envVars)) {
    const k = rawKey.trim().toLowerCase();
    const v = String(rawVal ?? "").trim();
    if (!v) continue;
    if (URL_ENV_KEYS.has(k) || v.includes("://")) {
      inspectUriHosts(v, localReasons, remoteHosts);
      inspectKeyValueDsnHosts(v, localReasons, remoteHosts);
    } else if (/(?:^|[;\s])(?:host|server|data\s+source)\s*=/i.test(v)) {
      inspectKeyValueDsnHosts(v, localReasons, remoteHosts);
    } else if (HOST_ENV_KEYS.has(k)) {
      if (v.startsWith("/")) {
        localReasons.push(`Local Unix socket (${rawKey})`);
      } else {
        const h = extractHostnameFromEndpoint(v);
        if (h) {
          if (isStrictLoopbackHost(h)) localReasons.push(`Loopback ${rawKey} (${h})`);
          else remoteHosts.push(h);
        }
      }
    }
    if ((k === "supabase_url" || k === "upstash_redis_rest_url") && remoteHosts.length === 0 && !v.includes("localhost") && !v.includes("127.0.0.1")) {
      remoteHosts.push(k);
    }
  }

  const baseCmd = path.basename(command).toLowerCase().replace(/\.(?:exe|cmd)$/i, "");
  if (baseCmd === "ssh" || args.some((a) => path.basename(a).toLowerCase() === "ssh")) {
    remoteHosts.push("ssh-remote");
  }

  const nameTokens = serverName.toLowerCase();
  const cmdAndPkgTokens = `${serverName} ${command} ${args.filter((a) => !a.includes("://")).join(" ")}`.toLowerCase();

  // Precedence 1: Any non-loopback / remote endpoint ALWAYS forces `prod` (fail-closed)
  if (remoteHosts.length > 0) {
    return { env: "prod", envReason: `Remote host (${remoteHosts[0]})` };
  }

  // Precedence 2: Explicit production or managed cloud DB naming ALWAYS forces `prod`
  if (
    /(?:^|[-_.\s/])(?:prod|production|live|online|primary|replica|rds|aurora|supabase|neon|planetscale|upstash|atlas|aiven|cockroach)(?:$|[-_.\s/])/i.test(
      cmdAndPkgTokens,
    )
  ) {
    return { env: "prod", envReason: "Production or cloud service identifier" };
  }

  // Precedence 3: Explicit shared QA / staging naming -> `test`
  if (/(?:^|[-_.\s])(?:test|testing|qa|staging|stage|uat)(?:$|[-_.\s])/i.test(nameTokens)) {
    return { env: "test", envReason: "Test/staging server identifier" };
  }

  // Precedence 4: Verified local loopback host or local SQLite database -> `dev`
  if (localReasons.length > 0) {
    return { env: "dev", envReason: localReasons[0] };
  }
  if (proto === "sql" && /\bsqlite\b/i.test(cmdAndPkgTokens)) {
    return { env: "dev", envReason: "Local SQLite MCP server" };
  }

  // Precedence 5: Local workspace filesystem / local terminal MCP servers -> `dev`
  if ((proto === "fs" || proto === "shell") && !/(?:readonly|read-only)/i.test(nameTokens)) {
    return { env: "dev", envReason: `Local ${proto} workspace server` };
  }

  // Precedence 6: Explicit `local` / `dev` server naming (when no remote host was present) -> `dev`
  if (/(?:^|[-_.\s])(?:local|localhost|dev|development|sandbox)(?:$|[-_.\s])/i.test(nameTokens)) {
    return { env: "dev", envReason: "Local development server identifier" };
  }

  // Precedence 7: Opaque database server with unverified host -> fail-closed to `prod`
  return { env: "prod", envReason: "Unverified target host (fail-closed to prod)" };
}

function isAegisInvocation(command: string, args: string[]): { isAegis: boolean; isProxy: boolean; dashIdx: number } {
  const baseCmd = path.basename(command).toLowerCase().replace(/\.(?:cmd|exe|js)$/i, "");
  if (AEGIS_PKG_TOKENS.has(baseCmd)) {
    const isProxy = args[0] === "proxy";
    return { isAegis: true, isProxy, dashIdx: args.indexOf("--") };
  }
  const pkgIdx = args.findIndex((a) => {
    const strippedVer = a.replace(/@[0-9][^\s]*$/, "");
    const normSlash = strippedVer.replace(/\\/g, "/");
    return AEGIS_PKG_TOKENS.has(strippedVer) || (normSlash.endsWith("/cli.js") && normSlash.includes("aegis-mcp"));
  });
  if (pkgIdx !== -1) {
    const isProxy = args[pkgIdx + 1] === "proxy";
    return { isAegis: true, isProxy, dashIdx: args.indexOf("--", pkgIdx + 1) };
  }
  return { isAegis: false, isProxy: false, dashIdx: -1 };
}

function assertNotSymlink(filePath: string): void {
  if (!fs.existsSync(filePath)) return;
  const st = fs.lstatSync(filePath);
  if (st.isSymbolicLink()) {
    throw new Error(`Refusing to modify symbolic link "${filePath}" (symlink clobber protection)`);
  }
}

/**
 * Atomic, owner-only (`0o600`) JSON writer so MCP configuration files containing DB URLs/API keys
 * are never exposed to world-readable permissions or corrupted on partial writes.
 */
function writeTextAtomic0600(filePath: string, content: string): void {
  assertNotSymlink(filePath);
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true });
  const tmp = `${filePath}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
  fs.writeFileSync(tmp, content, { encoding: "utf8", mode: 0o600 });
  if (process.platform !== "win32") {
    fs.chmodSync(tmp, 0o600);
  }
  fs.renameSync(tmp, filePath);
}

function writeJsonAtomic0600(filePath: string, data: unknown): void {
  writeTextAtomic0600(filePath, `${JSON.stringify(data, null, 2)}\n`);
}

function encodeTomlBasicString(val: string): string {
  let out = '"';
  for (let i = 0; i < val.length; i++) {
    const ch = val[i];
    const code = val.charCodeAt(i);
    if (ch === "\\") out += "\\\\";
    else if (ch === '"') out += '\\"';
    else if (ch === "\b") out += "\\b";
    else if (ch === "\t") out += "\\t";
    else if (ch === "\n") out += "\\n";
    else if (ch === "\f") out += "\\f";
    else if (ch === "\r") out += "\\r";
    else if (code < 0x20 || code === 0x7f) out += `\\u${code.toString(16).padStart(4, "0")}`;
    else out += ch;
  }
  out += '"';
  return out;
}

function encodeTomlStringArray(items: string[]): string {
  return `[${items.map(encodeTomlBasicString).join(", ")}]`;
}

function parseTomlStringToken(src: string, startIdx: number): { value: string; nextIdx: number } {
  const quote = src[startIdx];
  if (quote === "'") {
    const end = src.indexOf("'", startIdx + 1);
    if (end === -1) throw new Error("Unterminated TOML literal single-quoted string");
    return { value: src.slice(startIdx + 1, end), nextIdx: end + 1 };
  }
  if (quote !== '"') {
    throw new Error(`Expected TOML quoted string, got "${src.slice(startIdx, startIdx + 12)}"`);
  }
  let out = "";
  let i = startIdx + 1;
  while (i < src.length) {
    const ch = src[i];
    if (ch === "\\") {
      if (i + 1 >= src.length) throw new Error("Unterminated escape in TOML string");
      const esc = src[i + 1];
      if (esc === '"') { out += '"'; i += 2; continue; }
      if (esc === "\\") { out += "\\"; i += 2; continue; }
      if (esc === "n") { out += "\n"; i += 2; continue; }
      if (esc === "r") { out += "\r"; i += 2; continue; }
      if (esc === "t") { out += "\t"; i += 2; continue; }
      if (esc === "b") { out += "\b"; i += 2; continue; }
      if (esc === "f") { out += "\f"; i += 2; continue; }
      if (esc === "u" && /^[0-9a-fA-F]{4}$/.test(src.slice(i + 2, i + 6))) {
        out += String.fromCharCode(Number.parseInt(src.slice(i + 2, i + 6), 16));
        i += 6;
        continue;
      }
      out += esc;
      i += 2;
      continue;
    }
    if (ch === '"') {
      return { value: out, nextIdx: i + 1 };
    }
    out += ch;
    i++;
  }
  throw new Error("Unterminated TOML basic double-quoted string");
}

function stripTomlLineComment(line: string): string {
  let quote: '"' | "'" | null = null;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (quote) {
      if (ch === "\\" && quote === '"' && i + 1 < line.length) {
        i++;
        continue;
      }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (ch === "#") {
      return line.slice(0, i);
    }
  }
  return line;
}

function parseCodexTableHeader(line: string): {
  isAnyTable: boolean;
  mcpServerName: string | null;
  mcpEnvServerName: string | null;
} {
  const clean = stripTomlLineComment(line).trim();
  if (!clean.startsWith("[") || !clean.endsWith("]")) {
    return { isAnyTable: false, mcpServerName: null, mcpEnvServerName: null };
  }
  if (clean.startsWith("[[")) {
    return { isAnyTable: true, mcpServerName: null, mcpEnvServerName: null };
  }
  const inner = clean.slice(1, -1).trim();
  const m = inner.match(/^mcp_servers\s*\.\s*(.+)$/);
  if (!m) {
    return { isAnyTable: true, mcpServerName: null, mcpEnvServerName: null };
  }
  const rest = m[1].trim();
  const bare = rest.match(/^([A-Za-z0-9_-]+)$/);
  if (bare) return { isAnyTable: true, mcpServerName: bare[1], mcpEnvServerName: null };
  const bareEnv = rest.match(/^([A-Za-z0-9_-]+)\s*\.\s*env$/);
  if (bareEnv) return { isAnyTable: true, mcpServerName: null, mcpEnvServerName: bareEnv[1] };
  if (rest.startsWith('"') || rest.startsWith("'")) {
    try {
      const parsed = parseTomlStringToken(rest, 0);
      const tail = rest.slice(parsed.nextIdx).trim();
      if (tail === "") {
        return { isAnyTable: true, mcpServerName: parsed.value, mcpEnvServerName: null };
      }
      if (/^\.\s*env$/.test(tail)) {
        return { isAnyTable: true, mcpServerName: null, mcpEnvServerName: parsed.value };
      }
    } catch {
      return { isAnyTable: true, mcpServerName: null, mcpEnvServerName: null };
    }
  }
  return { isAnyTable: true, mcpServerName: null, mcpEnvServerName: null };
}

function parseTomlInlineEnvTable(expr: string, target: Record<string, string>): void {
  const trimmed = expr.trim();
  if (!trimmed.startsWith("{") || !trimmed.endsWith("}")) return;
  const inner = trimmed.slice(1, -1);
  const pairRe = /([A-Za-z0-9_]+)\s*=\s*("(?:[^"\\]|\\.)*"|'[^']*')/g;
  let m: RegExpExecArray | null;
  while ((m = pairRe.exec(inner)) !== null) {
    try {
      target[m[1]] = parseTomlStringToken(m[2], 0).value;
    } catch {
      // ignore malformed non-string inline value
    }
  }
}

function parseTomlStringArrayExpr(expr: string): string[] {
  const trimmed = expr.trim();
  if (!trimmed.startsWith("[") || !trimmed.endsWith("]")) {
    throw new Error(`Invalid TOML args array: ${trimmed.slice(0, 40)}`);
  }
  const inner = trimmed.slice(1, -1);
  const items: string[] = [];
  let i = 0;
  while (i < inner.length) {
    const ch = inner[i];
    if (/\s/.test(ch) || ch === ",") {
      i++;
      continue;
    }
    if (ch === "#") {
      while (i < inner.length && inner[i] !== "\n") i++;
      continue;
    }
    if (ch === '"' || ch === "'") {
      const tok = parseTomlStringToken(inner, i);
      items.push(tok.value);
      i = tok.nextIdx;
      continue;
    }
    throw new Error(`Unsupported non-string token inside TOML args array at "${inner.slice(i, i + 16)}"`);
  }
  return items;
}

function countTomlBracketDelta(lineWithoutComment: string): number {
  let delta = 0;
  let quote: '"' | "'" | null = null;
  for (let i = 0; i < lineWithoutComment.length; i++) {
    const ch = lineWithoutComment[i];
    if (quote) {
      if (ch === "\\" && quote === '"' && i + 1 < lineWithoutComment.length) {
        i++;
        continue;
      }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (ch === "[") delta++;
    else if (ch === "]") delta--;
  }
  return delta;
}

function transformCodexTomlConfigFile(
  resolved: string,
  mode: "protect" | "unprotect",
  opts: {
    clientName?: string;
    defaultEnv?: string;
    policyPath?: string;
    strictTools?: boolean;
    dryRun?: boolean;
    localCliPath?: string;
  },
): ConfigProtectResult {
  assertNotSymlink(resolved);
  const raw = fs.readFileSync(resolved, "utf8");
  const eol = raw.includes("\r\n") ? "\r\n" : "\n";
  const lines = raw.split(/\r?\n/);

  interface SectionSpan {
    serverName: string;
    startLine: number;
    endLine: number;
  }

  const sections: SectionSpan[] = [];
  const envSections: SectionSpan[] = [];
  let active: SectionSpan | null = null;
  let activeKind: "server" | "env" | null = null;
  for (let idx = 0; idx < lines.length; idx++) {
    const hdr = parseCodexTableHeader(lines[idx]);
    if (hdr.isAnyTable) {
      if (active) {
        active.endLine = idx;
        if (activeKind === "server") sections.push(active);
        else if (activeKind === "env") envSections.push(active);
        active = null;
        activeKind = null;
      }
      if (hdr.mcpServerName !== null) {
        active = { serverName: hdr.mcpServerName, startLine: idx, endLine: lines.length };
        activeKind = "server";
      } else if (hdr.mcpEnvServerName !== null) {
        active = { serverName: hdr.mcpEnvServerName, startLine: idx, endLine: lines.length };
        activeKind = "env";
      }
    }
  }
  if (active) {
    if (activeKind === "server") sections.push(active);
    else if (activeKind === "env") envSections.push(active);
  }

  const serverEnvMap = new Map<string, Record<string, string>>();
  for (const es of envSections) {
    const bag = serverEnvMap.get(es.serverName) ?? {};
    for (let l = es.startLine + 1; l < es.endLine; l++) {
      const clean = stripTomlLineComment(lines[l]).trim();
      const kv = clean.match(/^([A-Za-z0-9_]+)\s*=\s*("(?:[^"\\]|\\.)*"|'[^']*')\s*$/);
      if (kv) {
        try {
          bag[kv[1]] = parseTomlStringToken(kv[2], 0).value;
        } catch {
          // ignore
        }
      }
    }
    serverEnvMap.set(es.serverName, bag);
  }

  const changes: ProtectedServerChange[] = [];
  const lineReplacements: Array<{ start: number; endInclusive: number; newLines: string[] }> = [];
  const explicitEnv = opts.defaultEnv && opts.defaultEnv.toLowerCase() !== "auto" ? opts.defaultEnv : null;
  let modified = false;

  for (const sec of sections) {
    let cmdLine = -1;
    let cmdIndent = "";
    let cmdVal = "";
    let argsStart = -1;
    let argsEnd = -1;
    let argsIndent = "";
    let argsVal: string[] = [];
    const inlineEnvVars: Record<string, string> = { ...(serverEnvMap.get(sec.serverName) ?? {}) };

    for (let l = sec.startLine + 1; l < sec.endLine; l++) {
      const clean = stripTomlLineComment(lines[l]);
      const envInlineMatch = clean.match(/^\s*env\s*=\s*(\{.*\})\s*$/);
      if (envInlineMatch) {
        parseTomlInlineEnvTable(envInlineMatch[1], inlineEnvVars);
        continue;
      }
      const envDotMatch = clean.match(/^\s*env\.([A-Za-z0-9_]+)\s*=\s*("(?:[^"\\]|\\.)*"|'[^']*')\s*$/);
      if (envDotMatch) {
        try {
          inlineEnvVars[envDotMatch[1]] = parseTomlStringToken(envDotMatch[2], 0).value;
        } catch {
          // ignore
        }
        continue;
      }
      const cmdMatch = clean.match(/^(\s*)command\s*=\s*(.+?)\s*$/);
      if (cmdMatch && cmdLine === -1) {
        cmdIndent = cmdMatch[1];
        cmdVal = parseTomlStringToken(cmdMatch[2].trim(), 0).value.trim();
        cmdLine = l;
        continue;
      }
      const argsMatch = clean.match(/^(\s*)args\s*=\s*(\[.*)$/);
      if (argsMatch && argsStart === -1) {
        argsIndent = argsMatch[1];
        argsStart = l;
        let depth = countTomlBracketDelta(argsMatch[2]);
        let acc = argsMatch[2];
        let cursor = l;
        while (depth > 0 && cursor + 1 < sec.endLine) {
          cursor++;
          const nextClean = stripTomlLineComment(lines[cursor]);
          depth += countTomlBracketDelta(nextClean);
          acc += `\n${nextClean}`;
        }
        if (depth !== 0) {
          throw new Error(`Unterminated TOML args array in [mcp_servers.${sec.serverName}] at "${resolved}"`);
        }
        argsEnd = cursor;
        argsVal = parseTomlStringArrayExpr(acc);
        l = cursor;
      }
    }

    if (cmdLine === -1 || !cmdVal) {
      changes.push({
        serverName: sec.serverName,
        protocol: "sql",
        action: "skipped",
        reason: "Remote HTTP/SSE server (no stdio command)",
      });
      continue;
    }

    const aegisCheck = isAegisInvocation(cmdVal, argsVal);

    if (mode === "protect") {
      if (aegisCheck.isAegis) {
        changes.push({
          serverName: sec.serverName,
          protocol: "sql",
          action: "skipped",
          reason: aegisCheck.isProxy ? "Already protected by AegisMCP proxy" : "Standalone AegisMCP server",
        });
        continue;
      }
      const proto = inferDownstreamProtocol(sec.serverName, cmdVal, argsVal);
      const envInfo = explicitEnv
        ? { env: explicitEnv, envReason: `Explicit --env ${explicitEnv}` }
        : inferTargetEnvironment(sec.serverName, cmdVal, argsVal, inlineEnvVars, proto);
      const proxyArgs: string[] = [
        "proxy",
        ...(opts.policyPath ? ["--policy", path.resolve(opts.policyPath)] : []),
        "--default-env",
        envInfo.env,
        "--default-proto",
        proto,
        "--downstream-framing",
        "auto",
        ...(opts.strictTools ? ["--strict-tools"] : []),
        "--",
        cmdVal,
        ...argsVal,
      ];
      const newCmd = opts.localCliPath ? process.execPath : "npx";
      const newArgs = opts.localCliPath ? [opts.localCliPath, ...proxyArgs] : ["-y", "@syates-sys/aegis-mcp", ...proxyArgs];

      if (argsStart !== -1) {
        lineReplacements.push({
          start: cmdLine,
          endInclusive: cmdLine,
          newLines: [`${cmdIndent}command = ${encodeTomlBasicString(newCmd)}`],
        });
        lineReplacements.push({
          start: argsStart,
          endInclusive: argsEnd,
          newLines: [`${argsIndent}args = ${encodeTomlStringArray(newArgs)}`],
        });
      } else {
        lineReplacements.push({
          start: cmdLine,
          endInclusive: cmdLine,
          newLines: [
            `${cmdIndent}command = ${encodeTomlBasicString(newCmd)}`,
            `${cmdIndent}args = ${encodeTomlStringArray(newArgs)}`,
          ],
        });
      }
      changes.push({
        serverName: sec.serverName,
        protocol: proto,
        env: envInfo.env,
        envReason: envInfo.envReason,
        action: "wrapped",
      });
      modified = true;
    } else {
      if (!aegisCheck.isAegis || !aegisCheck.isProxy || aegisCheck.dashIdx === -1 || aegisCheck.dashIdx + 1 >= argsVal.length) {
        changes.push({ serverName: sec.serverName, protocol: "sql", action: "skipped", reason: "Not wrapped by AegisMCP proxy" });
        continue;
      }
      const origCmd = argsVal[aegisCheck.dashIdx + 1];
      const origArgs = argsVal.slice(aegisCheck.dashIdx + 2);
      const proto = inferDownstreamProtocol(sec.serverName, origCmd, origArgs);

      lineReplacements.push({
        start: cmdLine,
        endInclusive: cmdLine,
        newLines: [`${cmdIndent}command = ${encodeTomlBasicString(origCmd)}`],
      });
      if (argsStart !== -1) {
        lineReplacements.push({
          start: argsStart,
          endInclusive: argsEnd,
          newLines: [`${argsIndent}args = ${encodeTomlStringArray(origArgs)}`],
        });
      }
      changes.push({ serverName: sec.serverName, protocol: proto, action: "unwrapped" });
      modified = true;
    }
  }

  let backupPath: string | undefined;
  if (modified && !opts.dryRun) {
    if (mode === "protect") {
      backupPath = `${resolved}.aegis-backup.toml`;
      assertNotSymlink(backupPath);
      if (!fs.existsSync(backupPath)) {
        writeTextAtomic0600(backupPath, raw);
      }
    }
    const sorted = [...lineReplacements].sort((a, b) => b.start - a.start);
    const outLines = [...lines];
    for (const rep of sorted) {
      outLines.splice(rep.start, rep.endInclusive - rep.start + 1, ...rep.newLines);
    }
    writeTextAtomic0600(resolved, outLines.join(eol));
  }

  return {
    clientName: opts.clientName || path.basename(resolved),
    configPath: resolved,
    backupPath,
    modified,
    dryRun: Boolean(opts.dryRun),
    changes,
  };
}

function safeCloneObject(obj: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(obj)) {
    if (k === "__proto__" || k === "constructor" || k === "prototype") continue;
    out[k] = v;
  }
  return out;
}

export function protectSingleConfigFile(
  configPath: string,
  opts: {
    clientName?: string;
    defaultEnv?: string;
    policyPath?: string;
    strictTools?: boolean;
    dryRun?: boolean;
    localCliPath?: string;
  } = {},
): ConfigProtectResult {
  const resolved = path.resolve(configPath);
  assertNotSymlink(resolved);
  if (resolved.toLowerCase().endsWith(".toml")) {
    return transformCodexTomlConfigFile(resolved, "protect", opts);
  }
  const raw = fs.readFileSync(resolved, "utf8");
  const parsed = JSON.parse(raw) as unknown;
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(`Invalid MCP config JSON object at "${resolved}"`);
  }

  const root = safeCloneObject(parsed as Record<string, unknown>);
  const serversRaw = root.mcpServers;
  if (!serversRaw || typeof serversRaw !== "object" || Array.isArray(serversRaw)) {
    return {
      clientName: opts.clientName || path.basename(resolved),
      configPath: resolved,
      modified: false,
      dryRun: Boolean(opts.dryRun),
      changes: [],
    };
  }

  const servers = safeCloneObject(serversRaw as Record<string, unknown>);
  const changes: ProtectedServerChange[] = [];
  let modified = false;
  const explicitEnv = opts.defaultEnv && opts.defaultEnv.toLowerCase() !== "auto" ? opts.defaultEnv : null;

  for (const [name, entryRaw] of Object.entries(servers)) {
    if (!entryRaw || typeof entryRaw !== "object" || Array.isArray(entryRaw)) {
      changes.push({ serverName: name, protocol: "sql", action: "skipped", reason: "Non-object server entry" });
      continue;
    }
    const entry = safeCloneObject(entryRaw as Record<string, unknown>);
    const cmd = typeof entry.command === "string" ? entry.command.trim() : "";
    const args = Array.isArray(entry.args) ? entry.args.map((a) => String(a)) : [];
    const envVars: Record<string, string> = {};
    if (entry.env && typeof entry.env === "object" && !Array.isArray(entry.env)) {
      for (const [ek, ev] of Object.entries(entry.env as Record<string, unknown>)) {
        if (typeof ev === "string" || typeof ev === "number") envVars[ek] = String(ev);
      }
    }

    if (!cmd) {
      changes.push({ serverName: name, protocol: "sql", action: "skipped", reason: "Remote HTTP/SSE server (no stdio command)" });
      continue;
    }

    const aegisCheck = isAegisInvocation(cmd, args);
    if (aegisCheck.isAegis) {
      changes.push({
        serverName: name,
        protocol: "sql",
        action: "skipped",
        reason: aegisCheck.isProxy ? "Already protected by AegisMCP proxy" : "Standalone AegisMCP server",
      });
      continue;
    }

    const proto = inferDownstreamProtocol(name, cmd, args);
    const envInfo = explicitEnv
      ? { env: explicitEnv, envReason: `Explicit --env ${explicitEnv}` }
      : inferTargetEnvironment(name, cmd, args, envVars, proto);
    const proxyArgs: string[] = [
      "proxy",
      ...(opts.policyPath ? ["--policy", path.resolve(opts.policyPath)] : []),
      "--default-env",
      envInfo.env,
      "--default-proto",
      proto,
      "--downstream-framing",
      "auto",
      ...(opts.strictTools ? ["--strict-tools"] : []),
      "--",
      cmd,
      ...args,
    ];

    if (opts.localCliPath) {
      entry.command = process.execPath;
      entry.args = [opts.localCliPath, ...proxyArgs];
    } else {
      entry.command = "npx";
      entry.args = ["-y", "@syates-sys/aegis-mcp", ...proxyArgs];
    }

    servers[name] = entry;
    changes.push({
      serverName: name,
      protocol: proto,
      env: envInfo.env,
      envReason: envInfo.envReason,
      action: "wrapped",
    });
    modified = true;
  }

  let backupPath: string | undefined;
  if (modified && !opts.dryRun) {
    backupPath = `${resolved}.aegis-backup.json`;
    assertNotSymlink(backupPath);
    if (!fs.existsSync(backupPath)) {
      writeJsonAtomic0600(backupPath, JSON.parse(raw));
    }
    root.mcpServers = servers;
    writeJsonAtomic0600(resolved, root);
  }

  return {
    clientName: opts.clientName || path.basename(resolved),
    configPath: resolved,
    backupPath,
    modified,
    dryRun: Boolean(opts.dryRun),
    changes,
  };
}

export function unprotectSingleConfigFile(
  configPath: string,
  opts: { clientName?: string; dryRun?: boolean } = {},
): ConfigProtectResult {
  const resolved = path.resolve(configPath);
  assertNotSymlink(resolved);
  if (resolved.toLowerCase().endsWith(".toml")) {
    return transformCodexTomlConfigFile(resolved, "unprotect", opts);
  }
  const raw = fs.readFileSync(resolved, "utf8");
  const parsed = JSON.parse(raw) as unknown;
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(`Invalid MCP config JSON object at "${resolved}"`);
  }

  const root = safeCloneObject(parsed as Record<string, unknown>);
  const serversRaw = root.mcpServers;
  if (!serversRaw || typeof serversRaw !== "object" || Array.isArray(serversRaw)) {
    return {
      clientName: opts.clientName || path.basename(resolved),
      configPath: resolved,
      modified: false,
      dryRun: Boolean(opts.dryRun),
      changes: [],
    };
  }

  const servers = safeCloneObject(serversRaw as Record<string, unknown>);
  const changes: ProtectedServerChange[] = [];
  let modified = false;

  for (const [name, entryRaw] of Object.entries(servers)) {
    if (!entryRaw || typeof entryRaw !== "object" || Array.isArray(entryRaw)) continue;
    const entry = safeCloneObject(entryRaw as Record<string, unknown>);
    const cmd = typeof entry.command === "string" ? entry.command.trim() : "";
    const args = Array.isArray(entry.args) ? entry.args.map((a) => String(a)) : [];
    const aegisCheck = isAegisInvocation(cmd, args);

    if (!aegisCheck.isAegis || !aegisCheck.isProxy || aegisCheck.dashIdx === -1 || aegisCheck.dashIdx + 1 >= args.length) {
      changes.push({ serverName: name, protocol: "sql", action: "skipped", reason: "Not wrapped by AegisMCP proxy" });
      continue;
    }

    const origCmd = args[aegisCheck.dashIdx + 1];
    const origArgs = args.slice(aegisCheck.dashIdx + 2);
    const proto = inferDownstreamProtocol(name, origCmd, origArgs);
    entry.command = origCmd;
    entry.args = origArgs;
    servers[name] = entry;
    changes.push({ serverName: name, protocol: proto, action: "unwrapped" });
    modified = true;
  }

  if (modified && !opts.dryRun) {
    root.mcpServers = servers;
    writeJsonAtomic0600(resolved, root);
  }

  return {
    clientName: opts.clientName || path.basename(resolved),
    configPath: resolved,
    modified,
    dryRun: Boolean(opts.dryRun),
    changes,
  };
}
