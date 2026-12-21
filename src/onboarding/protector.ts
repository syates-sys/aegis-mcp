import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { FirewallProtocol } from "../policy/types.js";

export interface ProtectedServerChange {
  serverName: string;
  protocol: FirewallProtocol;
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
  if (/(?:filesystem|server-fs|file-system|files)/.test(haystack)) return "fs";
  if (/(?:shell|bash|terminal|zsh|cmd|command|exec)/.test(haystack) && !/(?:postgres|mysql|sqlite)/.test(haystack)) {
    return "shell";
  }
  return "sql";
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

function parseCodexTableHeader(line: string): { isAnyTable: boolean; mcpServerName: string | null } {
  const clean = stripTomlLineComment(line).trim();
  if (!clean.startsWith("[") || !clean.endsWith("]")) {
    return { isAnyTable: false, mcpServerName: null };
  }
  if (clean.startsWith("[[")) {
    return { isAnyTable: true, mcpServerName: null };
  }
  const inner = clean.slice(1, -1).trim();
  const m = inner.match(/^mcp_servers\s*\.\s*(.+)$/);
  if (!m) {
    return { isAnyTable: true, mcpServerName: null };
  }
  const rest = m[1].trim();
  const bare = rest.match(/^([A-Za-z0-9_-]+)$/);
  if (bare) return { isAnyTable: true, mcpServerName: bare[1] };
  if (rest.startsWith('"') || rest.startsWith("'")) {
    try {
      const parsed = parseTomlStringToken(rest, 0);
      if (rest.slice(parsed.nextIdx).trim() === "") {
        return { isAnyTable: true, mcpServerName: parsed.value };
      }
    } catch {
      return { isAnyTable: true, mcpServerName: null };
    }
  }
  return { isAnyTable: true, mcpServerName: null };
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
  let active: SectionSpan | null = null;
  for (let idx = 0; idx < lines.length; idx++) {
    const hdr = parseCodexTableHeader(lines[idx]);
    if (hdr.isAnyTable) {
      if (active) {
        active.endLine = idx;
        sections.push(active);
        active = null;
      }
      if (hdr.mcpServerName !== null) {
        active = { serverName: hdr.mcpServerName, startLine: idx, endLine: lines.length };
      }
    }
  }
  if (active) sections.push(active);

  const changes: ProtectedServerChange[] = [];
  const lineReplacements: Array<{ start: number; endInclusive: number; newLines: string[] }> = [];
  const targetEnv = opts.defaultEnv || "prod";
  let modified = false;

  for (const sec of sections) {
    let cmdLine = -1;
    let cmdIndent = "";
    let cmdVal = "";
    let argsStart = -1;
    let argsEnd = -1;
    let argsIndent = "";
    let argsVal: string[] = [];

    for (let l = sec.startLine + 1; l < sec.endLine; l++) {
      const clean = stripTomlLineComment(lines[l]);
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
      const proxyArgs: string[] = [
        "proxy",
        ...(opts.policyPath ? ["--policy", path.resolve(opts.policyPath)] : []),
        "--default-env",
        targetEnv,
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
      changes.push({ serverName: sec.serverName, protocol: proto, action: "wrapped" });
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
  const targetEnv = opts.defaultEnv || "prod";

  for (const [name, entryRaw] of Object.entries(servers)) {
    if (!entryRaw || typeof entryRaw !== "object" || Array.isArray(entryRaw)) {
      changes.push({ serverName: name, protocol: "sql", action: "skipped", reason: "Non-object server entry" });
      continue;
    }
    const entry = safeCloneObject(entryRaw as Record<string, unknown>);
    const cmd = typeof entry.command === "string" ? entry.command.trim() : "";
    const args = Array.isArray(entry.args) ? entry.args.map((a) => String(a)) : [];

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
    const proxyArgs: string[] = [
      "proxy",
      ...(opts.policyPath ? ["--policy", path.resolve(opts.policyPath)] : []),
      "--default-env",
      targetEnv,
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
    changes.push({ serverName: name, protocol: proto, action: "wrapped" });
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
