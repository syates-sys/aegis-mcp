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

export function discoverDefaultMcpConfigPaths(homedir = os.homedir(), cwd = process.cwd(), platform = process.platform): Array<{ clientName: string; configPath: string }> {
  const candidates: Array<{ clientName: string; configPath: string }> = [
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
function writeJsonAtomic0600(filePath: string, data: unknown): void {
  assertNotSymlink(filePath);
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true });
  const tmp = `${filePath}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
  const serialized = `${JSON.stringify(data, null, 2)}\n`;
  fs.writeFileSync(tmp, serialized, { encoding: "utf8", mode: 0o600 });
  if (process.platform !== "win32") {
    fs.chmodSync(tmp, 0o600);
  }
  fs.renameSync(tmp, filePath);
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
