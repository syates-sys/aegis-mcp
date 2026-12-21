import type { FirewallPolicy, FirewallProtocol, UnknownToolPolicy } from "../policy/types.js";

export interface ExtractedCheckItem {
  env: string;
  protocol: FirewallProtocol;
  statement: string;
  db?: string;
}

export type ExtractionOutcome =
  | { ok: true; items: ExtractedCheckItem[]; touchedEnvs: string[] }
  | { ok: false; ruleId: string; reason: string };

export interface ExtractionContext {
  toolName: string;
  defaultEnv?: string;
  defaultProtocol?: FirewallProtocol;
  unknownToolPolicy?: UnknownToolPolicy;
  passthroughTools?: string[];
  statementFields?: string[];
}

const BUILTIN_SAFE_INTROSPECTION_TOOLS = new Set([
  "list_tables",
  "list-tables",
  "describe_table",
  "describe-table",
  "list_schemas",
  "list-schemas",
  "list_databases",
  "list-databases",
  "list_collections",
  "list-collections",
  "collection_indexes",
  "collection-indexes",
  "collection_schema",
  "collection-schema",
  "get_schema",
  "db_info",
  "server_info",
  "list_allowed_directories",
  "list-allowed-directories",
]);

const SHELL_TOOL_NAME_RE =
  /(?:^|[_:-])(?:bash|sh|zsh|shell|terminal|exec_command|execute_command|run_command|run_terminal_cmd|run_script)(?:$|[_:-])/i;

const FS_READ_TOOL_RE =
  /^(?:read_file|read-file|read_text_file|read_media_file|read_multiple_files|list_directory|list-directory|list_directory_with_sizes|directory_tree|search_files|get_file_info|stat_file)$/i;

const FS_WRITE_TOOL_RE =
  /^(?:write_file|write-file|edit_file|edit-file|create_file|append_file|create_directory|mkdir|delete_file|remove_file|unlink_file|move_file|rename_file|copy_file)$/i;

const MUTATING_VERB_RE =
  /(?:^|[_:-])(?:delete|drop|truncate|remove|destroy|flush|purge|wipe|kill|exec|execute|run|write|update|insert|replace|upsert|set|hset|del|mutate|modify|alter|create|grant|revoke)(?:$|[_:-])/i;

function isExplicitMetadataOnlyCall(args: Record<string, unknown>): boolean {
  const engine = String(args.engine ?? "").trim().toLowerCase();
  const source = String(args.source ?? "").trim().toLowerCase();
  if (engine === "schema" || engine === "slowlog") return true;
  if (args.warm === true || args.tables !== undefined || args.collections !== undefined) return true;
  if (source === "sls" || source === "test_log") return true;
  return false;
}

function sanitizeIdent(raw: unknown): string {
  return String(raw ?? "")
    .trim()
    .replace(/[^a-zA-Z0-9_.$]/g, "");
}

function hasNonEmptyFilterObject(val: unknown): boolean {
  if (val === undefined || val === null) return false;
  if (typeof val === "string") {
    const t = val.trim();
    return Boolean(t && t !== "{}" && t.toLowerCase() !== "true" && t !== "1=1");
  }
  if (typeof val === "object" && !Array.isArray(val)) {
    return Object.keys(val as Record<string, unknown>).length > 0;
  }
  return Boolean(val);
}

/**
 * Synthesize deterministic SQL / Mongo / Redis statements from structured 3rd-party MCP tool schemas
 * (e.g. ORM `{ table: "users", action: "delete", id: 1 }`, MongoDB official MCP `delete-many`, or Redis MCP `set`/`delete`).
 */
function synthesizeStructuredToolStatement(
  toolName: string,
  args: Record<string, unknown>,
  fallbackEnv: string,
): ExtractedCheckItem | null {
  const lowerTool = toolName.trim().toLowerCase();
  const env = String(args.env ?? fallbackEnv ?? "").trim();
  const db = args.db !== undefined ? String(args.db) : args.database !== undefined ? String(args.database) : undefined;

  // 1. Structured MongoDB MCP tools (`collection` present)
  if (typeof args.collection === "string" && args.collection.trim()) {
    const coll = args.collection.trim().replace(/"/g, "");
    const actionRaw = String(args.action ?? args.operation ?? args.method ?? lowerTool).toLowerCase();
    const filterObj = args.filter ?? args.where ?? (args.id !== undefined ? { _id: args.id } : undefined);
    const filterJson = hasNonEmptyFilterObject(filterObj)
      ? typeof filterObj === "string"
        ? filterObj
        : JSON.stringify(filterObj)
      : "{}";

    if (/drop[_-]?collection|\bdrop\b/.test(actionRaw)) {
      return { env, protocol: "mongo", statement: `db.getCollection("${coll}").drop()`, db };
    }
    if (/delete[_-]?many|remove[_-]?many/.test(actionRaw)) {
      return { env, protocol: "mongo", statement: `db.getCollection("${coll}").deleteMany(${filterJson})`, db };
    }
    if (/delete|remove/.test(actionRaw)) {
      return { env, protocol: "mongo", statement: `db.getCollection("${coll}").deleteOne(${filterJson})`, db };
    }
    if (/update[_-]?many/.test(actionRaw)) {
      return { env, protocol: "mongo", statement: `db.getCollection("${coll}").updateMany(${filterJson}, {"$set":{"_v":1}})`, db };
    }
    if (/update|replace|upsert/.test(actionRaw)) {
      return { env, protocol: "mongo", statement: `db.getCollection("${coll}").updateOne(${filterJson}, {"$set":{"_v":1}})`, db };
    }
    if (/insert/.test(actionRaw)) {
      return { env, protocol: "mongo", statement: `db.getCollection("${coll}").insertOne({"_v":1})`, db };
    }
    if (/aggregate/.test(actionRaw)) {
      const pipe = Array.isArray(args.pipeline) ? JSON.stringify(args.pipeline) : "[]";
      return { env, protocol: "mongo", statement: `db.getCollection("${coll}").aggregate(${pipe})`, db };
    }
    if (/find|count|distinct|read|get|query/.test(actionRaw)) {
      return { env, protocol: "mongo", statement: `db.getCollection("${coll}").find(${filterJson})`, db };
    }
  }

  // 2. Structured ORM / SQL table+action tools (e.g. `{ table: "users", action: "delete", id: 1 }`)
  if (typeof args.table === "string" && args.table.trim() && args.tables === undefined && String(args.engine ?? "") !== "schema") {
    const tbl = sanitizeIdent(args.table) || "unknown_table";
    const actionRaw = String(args.action ?? args.operation ?? args.op ?? lowerTool).trim().toLowerCase();
    const hasFilter =
      hasNonEmptyFilterObject(args.where) ||
      hasNonEmptyFilterObject(args.filter) ||
      (args.id !== undefined && args.id !== null && String(args.id).trim() !== "");
    const whereSuffix = hasFilter ? " WHERE id = 1" : "";

    if (/^(?:drop|truncate)/.test(actionRaw) || /(?:^|[_-])(?:drop|truncate)(?:$|[_-])/.test(actionRaw)) {
      return { env, protocol: "sql", statement: `DROP TABLE ${tbl}`, db };
    }
    if (/delete|remove|destroy/.test(actionRaw)) {
      return { env, protocol: "sql", statement: `DELETE FROM ${tbl}${whereSuffix}`, db };
    }
    if (/update|modify|patch/.test(actionRaw)) {
      return { env, protocol: "sql", statement: `UPDATE ${tbl} SET _col = 1${whereSuffix}`, db };
    }
    if (/insert|create_row|add_row|upsert|replace/.test(actionRaw)) {
      return { env, protocol: "sql", statement: `INSERT INTO ${tbl} (_col) VALUES (1)`, db };
    }
    if (/select|read|get|find|list_rows|query/.test(actionRaw)) {
      return { env, protocol: "sql", statement: `SELECT * FROM ${tbl} LIMIT 50`, db };
    }
  }

  // 3. Structured Redis / KV MCP tools (`key` or Redis tool names like `set`, `get`, `delete`, `keys`, `flushall`)
  const redisToolMatch = lowerTool.replace(/^redis[_:-]/, "");
  if (typeof args.key === "string" || ["flushall", "flushdb", "keys"].includes(redisToolMatch)) {
    const key = String(args.key ?? "*").trim() || "k";
    if (redisToolMatch === "flushall") return { env, protocol: "redis", statement: "FLUSHALL", db };
    if (redisToolMatch === "flushdb") return { env, protocol: "redis", statement: "FLUSHDB", db };
    if (redisToolMatch === "keys" || (redisToolMatch === "list" && args.pattern !== undefined)) {
      return { env, protocol: "redis", statement: `KEYS ${String(args.pattern ?? "*")}`, db };
    }
    if (redisToolMatch === "set" || redisToolMatch === "setex") {
      return { env, protocol: "redis", statement: `SET ${key} val`, db };
    }
    if (redisToolMatch === "hset") {
      return { env, protocol: "redis", statement: `HSET ${key} field val`, db };
    }
    if (redisToolMatch === "delete" || redisToolMatch === "del") {
      return { env, protocol: "redis", statement: `DEL ${key}`, db };
    }
    if (redisToolMatch === "expire") {
      return { env, protocol: "redis", statement: `EXPIRE ${key} 60`, db };
    }
    if (["get", "hget", "hgetall", "ttl", "type", "exists", "lrange", "smembers", "zrange"].includes(redisToolMatch)) {
      return { env, protocol: "redis", statement: `${redisToolMatch.toUpperCase()} ${key}`, db };
    }
  }

  return null;
}

function pickStringArg(args: Record<string, unknown>, keys: string[]): string {
  for (const k of keys) {
    const v = args[k];
    if (typeof v === "string" && v.trim()) return v.trim();
  }
  return "";
}

function extractFilesystemItems(
  toolName: string,
  args: Record<string, unknown>,
  fallbackEnv: string,
): { items: ExtractedCheckItem[]; invalidReason?: string } {
  const lowerTool = toolName.trim().toLowerCase();
  const env = String(args.env ?? fallbackEnv ?? "").trim();

  if (/^(?:move[_-]file|rename[_-]file|copy[_-]file)$/.test(lowerTool)) {
    const src = pickStringArg(args, ["source", "from", "src", "source_path", "sourcePath", "old_path", "oldPath"]);
    const dst = pickStringArg(args, [
      "destination",
      "to",
      "dst",
      "dest",
      "dest_path",
      "destPath",
      "target",
      "new_path",
      "newPath",
    ]);
    if (!src || !dst) {
      return {
        items: [],
        invalidReason: `Two-path filesystem tool "${toolName}" requires both source and destination string paths (fail-closed)`,
      };
    }
    const isCopy = lowerTool.startsWith("copy");
    return {
      items: [
        { env, protocol: "fs", statement: `${isCopy ? "READ" : "MOVE"} ${src}` },
        { env, protocol: "fs", statement: `WRITE ${dst}` },
      ],
    };
  }

  if (args.paths !== undefined && (FS_READ_TOOL_RE.test(lowerTool) || FS_WRITE_TOOL_RE.test(lowerTool))) {
    if (!Array.isArray(args.paths) || args.paths.length === 0) {
      return {
        items: [],
        invalidReason: `Filesystem tool "${toolName}" requires a non-empty string array in "paths" (fail-closed)`,
      };
    }
    const op = FS_WRITE_TOOL_RE.test(lowerTool) ? "WRITE" : "READ";
    const items: ExtractedCheckItem[] = [];
    for (let i = 0; i < args.paths.length; i++) {
      const p = args.paths[i];
      if (typeof p !== "string" || !p.trim()) {
        return {
          items: [],
          invalidReason: `Filesystem tool "${toolName}" paths[${i}] must be a non-empty string (fail-closed)`,
        };
      }
      items.push({ env, protocol: "fs", statement: `${op} ${p.trim()}` });
    }
    return { items };
  }

  const rawPath = pickStringArg(args, [
    "path",
    "file_path",
    "filePath",
    "target_file",
    "filename",
    "file",
    "uri",
    "dir",
    "directory",
    "folder",
    "root",
  ]);

  if (rawPath && (FS_READ_TOOL_RE.test(lowerTool) || FS_WRITE_TOOL_RE.test(lowerTool))) {
    let op = "READ";
    if (/delete|remove|unlink/i.test(lowerTool)) op = "DELETE";
    else if (/mkdir|create_directory/i.test(lowerTool)) op = "MKDIR";
    else if (/list_directory|list-directory|directory_tree/i.test(lowerTool)) op = "LIST";
    else if (/search_files/i.test(lowerTool)) op = "SEARCH";
    else if (/get_file_info|stat/i.test(lowerTool)) op = "STAT";
    else if (FS_WRITE_TOOL_RE.test(lowerTool)) op = "WRITE";
    return { items: [{ env, protocol: "fs", statement: `${op} ${rawPath}` }] };
  }

  return { items: [] };
}

function inferSingleItem(args: Record<string, unknown>, ctx: ExtractionContext): ExtractedCheckItem | null {
  const fallbackEnv = ctx.defaultEnv || "";
  const source = String(args.source ?? "").trim().toLowerCase();
  const rawCmd = args.command ?? args.cmd ?? args.CommandLine;
  const lowerTool = ctx.toolName.trim().toLowerCase();

  // 1. Shell / Terminal MCP tools (`execute_command`, `run_command`, `bash`, or `--default-proto shell`)
  if (
    source !== "test_redis" &&
    (ctx.defaultProtocol === "shell" || (rawCmd !== undefined && SHELL_TOOL_NAME_RE.test(lowerTool)))
  ) {
    const cmdSource = rawCmd ?? args.script ?? args.code ?? args.statement;
    if (cmdSource !== undefined) {
      let cmd = Array.isArray(cmdSource) ? cmdSource.join(" ") : String(cmdSource);
      if (Array.isArray(args.args) && args.args.length > 0) {
        cmd = `${cmd} ${args.args.map((a) => String(a)).join(" ")}`;
      }
      if (cmd.trim()) {
        return {
          env: String(args.env ?? fallbackEnv),
          protocol: "shell",
          statement: cmd.trim(),
        };
      }
    }
  }

  if (source === "test_redis" || rawCmd !== undefined || ctx.defaultProtocol === "redis") {
    const cmdSource = rawCmd ?? (ctx.defaultProtocol === "redis" ? args.query ?? args.statement : undefined);
    if (cmdSource !== undefined) {
      const cmd = Array.isArray(cmdSource) ? cmdSource.join(" ") : String(cmdSource);
      if (cmd.trim()) {
        return {
          env: String(args.env ?? (source === "test_redis" ? "test" : fallbackEnv)),
          protocol: "redis",
          statement: cmd,
          db: args.db ? String(args.db) : undefined,
        };
      }
    }
  }

  let rawQuery = String(args.query ?? args.sql ?? args.statement ?? args.q ?? args.script ?? args.code ?? "").trim();
  if (!rawQuery && ctx.statementFields) {
    for (const customField of ctx.statementFields) {
      const candidate = args[customField];
      if (typeof candidate === "string" && candidate.trim()) {
        rawQuery = candidate.trim();
        break;
      }
    }
  }

  if (rawQuery) {
    const engine = String(args.engine ?? "").trim().toLowerCase();
    const isMongo =
      ctx.defaultProtocol === "mongo" ||
      engine === "mongo" ||
      /^(?:show\s+collections\b|db\s*[.[])/i.test(rawQuery);
    const proto: FirewallProtocol =
      ctx.defaultProtocol === "redis"
        ? "redis"
        : ctx.defaultProtocol === "fs"
          ? "fs"
          : ctx.defaultProtocol === "shell"
            ? "shell"
            : isMongo
              ? "mongo"
              : "sql";
    return {
      env: String(args.env ?? fallbackEnv),
      protocol: proto,
      statement: rawQuery,
      db: args.db ? String(args.db) : undefined,
    };
  }

  return synthesizeStructuredToolStatement(ctx.toolName, args, fallbackEnv);
}

/**
 * Unified Zero-Trust MCP statement extractor shared across `aegis proxy` and `aegis gateway`.
 * - Supports `--default-env` / `policy.defaultEnv` for zero-config compatibility with official community MCP servers.
 * - Synthesizes structured ORM (`{ table, action }`), MongoDB MCP, and Redis MCP tool arguments into canonical statements.
 * - Enforces `unknownToolPolicy` ('deny' | 'allow_readonly' | 'passthrough') to close arbitrary tool passthrough blind spots.
 */
export function extractMcpToolStatements(
  args: Record<string, unknown>,
  policy: FirewallPolicy,
  overrides: {
    toolName?: string;
    defaultEnv?: string;
    defaultProtocol?: FirewallProtocol;
    strictTools?: boolean;
  } = {},
): ExtractionOutcome {
  const ctx: ExtractionContext = {
    toolName: overrides.toolName || "",
    defaultEnv: overrides.defaultEnv || process.env.AEGIS_DEFAULT_ENV || policy.defaultEnv,
    defaultProtocol: overrides.defaultProtocol || (process.env.AEGIS_DEFAULT_PROTO as FirewallProtocol | undefined) || policy.defaultProtocol,
    unknownToolPolicy: overrides.strictTools ? "deny" : policy.unknownToolPolicy || "allow_readonly",
    passthroughTools: policy.passthroughTools,
    statementFields: policy.statementFields,
  };

  const items: ExtractedCheckItem[] = [];
  const touchedEnvs = new Set<string>();
  const effectiveTopEnv = typeof args.env === "string" && args.env.trim() ? args.env.trim() : ctx.defaultEnv || "";
  if (effectiveTopEnv) {
    touchedEnvs.add(effectiveTopEnv.toLowerCase());
  }

  const fsExtracted = extractFilesystemItems(ctx.toolName, args, ctx.defaultEnv || "");
  if (fsExtracted.invalidReason) {
    return {
      ok: false,
      ruleId: "PROXY_FS_MISSING_PATH",
      reason: fsExtracted.invalidReason,
    };
  }
  if (fsExtracted.items.length > 0) {
    for (const fi of fsExtracted.items) {
      items.push(fi);
      if (fi.env.trim()) touchedEnvs.add(fi.env.trim().toLowerCase());
    }
  } else {
    const topSingle = inferSingleItem(args, ctx);
    if (topSingle) {
      items.push(topSingle);
      if (topSingle.env.trim()) touchedEnvs.add(topSingle.env.trim().toLowerCase());
    }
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
      } else if (ctx.defaultEnv) {
        touchedEnvs.add(ctx.defaultEnv.trim().toLowerCase());
      }
      const one = inferSingleItem(merged, ctx);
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

  // If no statements were extracted and it's not an explicit metadata/log call, apply unknownToolPolicy!
  if (items.length === 0 && !isExplicitMetadataOnlyCall(args)) {
    const lowerTool = ctx.toolName.trim().toLowerCase();
    const allowlist = new Set((ctx.passthroughTools ?? []).map((t) => t.trim().toLowerCase()).filter(Boolean));
    const isAllowlisted = allowlist.has(lowerTool) || BUILTIN_SAFE_INTROSPECTION_TOOLS.has(lowerTool);

    if (ctx.unknownToolPolicy === "deny" && !isAllowlisted) {
      return {
        ok: false,
        ruleId: "PROXY_UNKNOWN_TOOL_BLOCKED",
        reason: `Tool "${ctx.toolName || "unknown"}" carries no inspectable statement and is not in passthroughTools (strict fail-closed mode)`,
      };
    }

    // Fail-closed if a known Filesystem or Shell tool omitted a recognizable target path / command!
    if (!isAllowlisted && (FS_READ_TOOL_RE.test(lowerTool) || FS_WRITE_TOOL_RE.test(lowerTool) || ctx.defaultProtocol === "fs")) {
      return {
        ok: false,
        ruleId: "PROXY_FS_MISSING_PATH",
        reason: `Filesystem tool "${ctx.toolName}" provided no inspectable path parameter (fail-closed)`,
      };
    }
    if (!isAllowlisted && (SHELL_TOOL_NAME_RE.test(lowerTool) || ctx.defaultProtocol === "shell")) {
      return {
        ok: false,
        ruleId: "PROXY_SHELL_MISSING_CMD",
        reason: `Shell tool "${ctx.toolName}" provided no inspectable command parameter (fail-closed)`,
      };
    }

    if (ctx.unknownToolPolicy === "allow_readonly" && !isAllowlisted) {
      const actionHint = String(args.action ?? args.operation ?? args.op ?? "");
      if (MUTATING_VERB_RE.test(lowerTool) || (actionHint && MUTATING_VERB_RE.test(actionHint))) {
        return {
          ok: false,
          ruleId: "PROXY_UNVERIFIED_MUTATION_TOOL",
          reason: `Mutating tool/action "${ctx.toolName}${actionHint ? `:${actionHint}` : ""}" cannot bypass statement inspection; map its fields via statementFields or passthroughTools`,
        };
      }
    }
  }

  return { ok: true, items, touchedEnvs: Array.from(touchedEnvs) };
}
