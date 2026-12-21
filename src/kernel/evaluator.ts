import fs from "node:fs";
import path from "node:path";
import { compileSafePolicyRegex } from "../policy/safe-regex.js";
import type { EnvironmentPolicy, EvaluationDecision, EvaluationRequest, FirewallPolicy } from "../policy/types.js";
import { defaultMutationLimiter, type MutationRateLimiter } from "./rate-limiter.js";

const SQL_READ_LEADS = new Set(["SELECT", "SHOW", "DESC", "DESCRIBE", "EXPLAIN", "WITH"]);
const SQL_MUTATION_LEADS = new Set(["INSERT", "UPDATE", "DELETE", "REPLACE"]);
const SQL_DEV_DDL_LEADS = new Set(["CREATE", "ALTER", "DROP", "TRUNCATE", "RENAME"]);
const SQL_FORBIDDEN_ADMIN_RE =
  /\b(?:DROP|TRUNCATE|ALTER|CREATE|GRANT|REVOKE|CALL|EXECUTE|PREPARE|DEALLOCATE|FLUSH|RESET|PURGE|KILL|LOCK|UNLOCK|RENAME|HANDLER|LOAD|SHUTDOWN|COPY|DO|ATTACH|DETACH)\b/i;
const SQL_ALWAYS_FORBIDDEN_ADMIN_RE =
  /\b(?:GRANT|REVOKE|CALL|EXECUTE|PREPARE|DEALLOCATE|FLUSH|RESET|PURGE|KILL|LOCK|UNLOCK|HANDLER|LOAD|SHUTDOWN|COPY|DO|ATTACH|DETACH)\b/i;

function isSafeDevSchemaMigrationDdl(unbacktickedSql: string, lead: string): boolean {
  const s = unbacktickedSql.trim();
  if (lead === "CREATE") {
    return /^CREATE\s+(?:(?:OR\s+REPLACE|TEMP|TEMPORARY|UNLOGGED|UNIQUE)\s+)*(?:TABLE|INDEX|VIEW|MATERIALIZED\s+VIEW|SEQUENCE|TYPE|DOMAIN)\b/i.test(s);
  }
  if (lead === "ALTER") {
    return /^ALTER\s+(?:TABLE|INDEX|VIEW|MATERIALIZED\s+VIEW|SEQUENCE|TYPE|DOMAIN)\b/i.test(s);
  }
  if (lead === "DROP") {
    return /^DROP\s+(?:TABLE|INDEX|VIEW|MATERIALIZED\s+VIEW|SEQUENCE|TYPE|DOMAIN)\b/i.test(s);
  }
  if (lead === "TRUNCATE") {
    return /^TRUNCATE\s+(?:TABLE\s+)?[a-zA-Z0-9_.]/i.test(s);
  }
  if (lead === "RENAME") {
    return /^RENAME\s+TABLE\b/i.test(s);
  }
  return false;
}
const SQL_FORBIDDEN_DML_RE =
  /\b(?:INSERT|UPDATE|DELETE|REPLACE|DROP|TRUNCATE|ALTER|CREATE|GRANT|REVOKE|SET|CALL|EXECUTE|PREPARE|DEALLOCATE|FLUSH|RESET|PURGE|KILL|LOCK|UNLOCK|RENAME|HANDLER|LOAD|SHUTDOWN|COPY|DO|ATTACH|DETACH)\b/i;
const SQL_BAD_PATTERNS: Array<[RegExp, string, string]> = [
  [/\bINTO\s*(?:OUTFILE|DUMPFILE|@)/i, "SQL_FILE_OR_VAR_OUT", "INTO OUTFILE/DUMPFILE/@ is forbidden"],
  [/:=/, "SQL_SESSION_VAR", "Session variable assignment (:=) is forbidden"],
  [/\bFOR\s+(?:UPDATE|SHARE)\b/i, "SQL_LOCK_CLAUSE", "FOR UPDATE/SHARE lock clause is forbidden in read-only mode"],
  [/\bLOCK\s+IN\s+SHARE\s+MODE\b/i, "SQL_LOCK_SHARE", "LOCK IN SHARE MODE is forbidden"],
  [/\bWRITABLE_SCHEMA\b/i, "SQL_DANGEROUS_FUNC", "SQLite writable_schema is forbidden"],
  [
    /\b(?:GET_LOCK|RELEASE_LOCK|RELEASE_ALL_LOCKS|LOAD_FILE|SLEEP|BENCHMARK|PG_READ_FILE|PG_READ_BINARY_FILE|PG_LS_DIR|PG_STAT_FILE|PG_EXECUTE_SERVER_PROGRAM|LO_IMPORT|LO_EXPORT|PG_TERMINATE_BACKEND|PG_CANCEL_BACKEND|SET_CONFIG|DBLINK|DBLINK_EXEC|LOAD_EXTENSION|FTS3_TOKENIZER)\s*\(/i,
    "SQL_DANGEROUS_FUNC",
    "Locking, file IO, admin, or DoS function is forbidden",
  ],
];

const ALWAYS_PROTECTED_CREDENTIAL_TABLES = [
  "mysql.user",
  "mysql.global_priv",
  "mysql.db",
  "mysql.tables_priv",
  "mysql.columns_priv",
  "mysql.procs_priv",
  "pg_shadow",
  "pg_authid",
  "pg_catalog.pg_shadow",
  "pg_catalog.pg_authid",
];

const MONGO_READ_METHODS = new Set([
  "find",
  "findOne",
  "countDocuments",
  "count",
  "estimatedDocumentCount",
  "distinct",
  "aggregate",
  "getIndexes",
  "stats",
]);
const MONGO_WRITE_METHODS = new Set([
  "insertOne",
  "insertMany",
  "updateOne",
  "updateMany",
  "replaceOne",
  "deleteOne",
  "deleteMany",
  "findOneAndUpdate",
  "findOneAndReplace",
  "findOneAndDelete",
]);
const MONGO_BANNED_OPS_RE = /(?:"|'|(?<=[\s{,]))\$(?:out|merge|where|function|accumulator|eval|currentOp|killOp|killCursors)\b/i;

const REDIS_READ_CMDS = new Set([
  "PING",
  "GET",
  "MGET",
  "TTL",
  "PTTL",
  "TYPE",
  "EXISTS",
  "STRLEN",
  "HGET",
  "HGETALL",
  "HMGET",
  "HLEN",
  "HKEYS",
  "HEXISTS",
  "LLEN",
  "LRANGE",
  "LINDEX",
  "SCARD",
  "SMEMBERS",
  "SISMEMBER",
  "ZCARD",
  "ZRANGE",
  "ZREVRANGE",
  "ZSCORE",
  "ZRANK",
  "ZCOUNT",
  "DBSIZE",
  "INFO",
  "SCAN",
  "KEYS",
]);

const REDIS_ALWAYS_FORBIDDEN_CMDS = new Set([
  "FLUSHALL",
  "EVAL",
  "EVALSHA",
  "SCRIPT",
  "CONFIG",
  "SHUTDOWN",
  "SLAVEOF",
  "REPLICAOF",
  "MODULE",
  "DEBUG",
  "ACL",
  "BGSAVE",
  "BGREWRITEAOF",
  "SAVE",
  "MIGRATE",
  "RESTORE",
]);

const REDIS_WRITE_CMDS = new Set([
  "FLUSHDB",
  "SET",
  "SETEX",
  "PSETEX",
  "SETNX",
  "MSET",
  "INCR",
  "DECR",
  "INCRBY",
  "DECRBY",
  "INCRBYFLOAT",
  "APPEND",
  "GETSET",
  "GETDEL",
  "DEL",
  "UNLINK",
  "EXPIRE",
  "PEXPIRE",
  "EXPIREAT",
  "PEXPIREAT",
  "PERSIST",
  "HSET",
  "HMSET",
  "HDEL",
  "HINCRBY",
  "HINCRBYFLOAT",
  "HSETNX",
  "LPUSH",
  "RPUSH",
  "LPOP",
  "RPOP",
  "LSET",
  "LREM",
  "LTRIM",
  "SADD",
  "SREM",
  "SPOP",
  "ZADD",
  "ZREM",
  "ZINCRBY",
  "ZREMRANGEBYRANK",
  "ZREMRANGEBYSCORE",
]);

function deny(
  req: EvaluationRequest,
  ruleId: string,
  reason: string,
  envCfg?: EnvironmentPolicy,
): EvaluationDecision {
  return {
    decision: "DENY",
    ruleId,
    reason,
    env: req.env,
    protocol: req.protocol,
    isMutation: false,
    requireReadAfterWrite: false,
    sessionReadOnly: envCfg?.sessionReadOnly ?? true,
  };
}

function checkApprovalPatterns(statement: string, envCfg: EnvironmentPolicy): { matched?: string; invalidError?: string } {
  for (const pat of envCfg.requireApprovalPatterns ?? []) {
    try {
      const re = compileSafePolicyRegex(pat, "i");
      if (re.test(statement)) return { matched: pat };
    } catch (err) {
      return { invalidError: err instanceof Error ? err.message : String(err) };
    }
  }
  return {};
}

function extractSqlMutationTargets(strippedSql: string, lead: string): { tables: string[]; multiTableAmbiguous: boolean } {
  const targets = new Set<string>();
  const addTbl = (raw: string | undefined) => {
    if (!raw) return;
    const cleaned = raw.replace(/[`"]/g, "").trim().toLowerCase();
    if (cleaned && !/^(?:ignore|low_priority|delayed|high_priority|quick|into|from|only|set|values|select)$/i.test(cleaned)) {
      const base = cleaned.includes(".") ? cleaned.split(".").pop()! : cleaned;
      targets.add(base);
    }
  };

  if (lead === "INSERT" || lead === "REPLACE") {
    const m = strippedSql.match(
      /^(?:INSERT|REPLACE)\s+(?:(?:LOW_PRIORITY|DELAYED|HIGH_PRIORITY|IGNORE)\s+)*(?:INTO\s+)?((?:[`"]?[a-zA-Z0-9_]+[`"]?\s*\.\s*)?[`"]?[a-zA-Z0-9_]+[`"]?)/i,
    );
    if (m) addTbl(m[1].replace(/\s+/g, ""));
    return { tables: Array.from(targets), multiTableAmbiguous: false };
  }

  if (lead === "UPDATE") {
    const m = strippedSql.match(/^UPDATE\s+(?:(?:LOW_PRIORITY|IGNORE)\s+)*([\s\S]+?)\s+SET\b/i);
    if (!m) return { tables: [], multiTableAmbiguous: true };
    const targetClause = m[1];
    if (/,|\bJOIN\b/i.test(targetClause)) {
      return { tables: [], multiTableAmbiguous: true };
    }
    const tm = targetClause.trim().match(/^((?:[`"]?[a-zA-Z0-9_]+[`"]?\s*\.\s*)?[`"]?[a-zA-Z0-9_]+[`"]?)/);
    if (tm) addTbl(tm[1].replace(/\s+/g, ""));
    return { tables: Array.from(targets), multiTableAmbiguous: false };
  }

  if (lead === "DELETE") {
    // Only single-table `DELETE [LOW_PRIORITY] [QUICK] [IGNORE] FROM tbl ...` is unambiguous under allowedWriteTables;
    // block `DELETE t2 FROM t1 JOIN t2` / `DELETE FROM ... USING ...` multi-table forms to prevent alias spoofing.
    const beforeWhere = strippedSql.split(/\bWHERE\b/i)[0] ?? strippedSql;
    if (/,|\bJOIN\b|\bUSING\b/i.test(beforeWhere)) {
      return { tables: [], multiTableAmbiguous: true };
    }
    const m = strippedSql.match(
      /^DELETE\s+(?:(?:LOW_PRIORITY|QUICK|IGNORE)\s+)*FROM\s+((?:[`"]?[a-zA-Z0-9_]+[`"]?\s*\.\s*)?[`"]?[a-zA-Z0-9_]+[`"]?)/i,
    );
    if (!m) return { tables: [], multiTableAmbiguous: true };
    addTbl(m[1].replace(/\s+/g, ""));
    return { tables: Array.from(targets), multiTableAmbiguous: false };
  }

  if (lead === "CREATE" || lead === "ALTER" || lead === "DROP" || lead === "TRUNCATE") {
    const head = strippedSql.split("(")[0] ?? strippedSql;
    if (lead === "DROP" && head.includes(",")) {
      return { tables: [], multiTableAmbiguous: true };
    }
    const m = strippedSql.match(
      /^(?:CREATE\s+(?:(?:TEMP|TEMPORARY|UNLOGGED)\s+)*TABLE|ALTER\s+TABLE|DROP\s+TABLE|TRUNCATE(?:\s+TABLE)?)\s+(?:IF\s+(?:NOT\s+)?EXISTS\s+)?((?:[`"]?[a-zA-Z0-9_]+[`"]?\s*\.\s*)?[`"]?[a-zA-Z0-9_]+[`"]?)/i,
    );
    if (!m) return { tables: [], multiTableAmbiguous: true };
    addTbl(m[1].replace(/\s+/g, ""));
    return { tables: Array.from(targets), multiTableAmbiguous: false };
  }

  return { tables: [], multiTableAmbiguous: false };
}

function matchDollarQuote(
  s: string,
  start: number,
): { matched: false } | { matched: true; tagLen: number; end: number | null } {
  if (s[start] !== "$") return { matched: false };
  const rest = s.slice(start);
  const m = rest.match(/^\$(?:[A-Za-z_][A-Za-z0-9_]*)?\$/);
  if (!m) return { matched: false };
  const tag = m[0];
  const closeIdx = s.indexOf(tag, start + tag.length);
  return { matched: true, tagLen: tag.length, end: closeIdx === -1 ? null : closeIdx + tag.length };
}

interface BoolApprox {
  taut: boolean;
  contra: boolean;
}

const NON_COL_WHERE_WORDS = new Set([
  "TRUE",
  "FALSE",
  "NULL",
  "IS",
  "NOT",
  "AND",
  "OR",
  "IN",
  "BINARY",
  "UNKNOWN",
  "LIKE",
  "ILIKE",
  "SIMILAR",
  "TO",
  "BETWEEN",
  "ESCAPE",
  "REGEXP",
  "RLIKE",
  "DIV",
  "MOD",
  "XOR",
  "_LIST_",
]);

function fnv1aHex8(s: string): string {
  let h = 0x811c9dc5;
  const bytes = Buffer.from(s, "utf8");
  for (let i = 0; i < bytes.length; i++) {
    h ^= bytes[i];
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h.toString(16).toUpperCase().padStart(8, "0");
}

function maskPostgresOnConflictDo(kwSafe: string): string {
  const tokens = kwSafe.trim().split(/\s+/);
  let sawOnConflict = false;
  const out: string[] = [];
  for (let i = 0; i < tokens.length; ) {
    if (i + 1 < tokens.length && /^ON$/i.test(tokens[i]) && /^CONFLICT$/i.test(tokens[i + 1])) {
      sawOnConflict = true;
      out.push(tokens[i], tokens[i + 1]);
      i += 2;
      continue;
    }
    if (sawOnConflict && /^DO$/i.test(tokens[i])) {
      if (i + 1 < tokens.length && /^NOTHING$/i.test(tokens[i + 1])) {
        out.push("_upsert_nothing_");
        i += 2;
        continue;
      }
      if (i + 2 < tokens.length && /^UPDATE$/i.test(tokens[i + 1]) && /^SET$/i.test(tokens[i + 2])) {
        out.push("_upsert_set_");
        i += 3;
        continue;
      }
    }
    out.push(tokens[i]);
    i++;
  }
  return out.join(" ");
}

function isColOrParamWhereToken(tok: string): boolean {
  if (tok === "?" || tok.startsWith("$") || tok === "_TUPLE_COL_") return true;
  if (tok === "_SUBQ_" || tok === "_LIST_" || tok === "''" || tok.startsWith("_STR_")) return false;
  return /^[A-Z_]/.test(tok) && !NON_COL_WHERE_WORDS.has(tok);
}

function normalizeWhereTokens(raw: string[]): string[] | null {
  const out: string[] = [];
  let i = 0;
  while (i < raw.length) {
    if (raw[i] === "(") {
      let depth = 0;
      let close = -1;
      for (let j = i; j < raw.length; j++) {
        if (raw[j] === "(") depth++;
        else if (raw[j] === ")") {
          depth--;
          if (depth === 0) {
            close = j;
            break;
          }
        }
      }
      if (close === -1) return null;
      const inner = raw.slice(i + 1, close);
      if (inner.length === 0) return null;

      const firstInner = inner[0];
      const prev = out.length > 0 ? out[out.length - 1] : "";
      const prevIsFuncOrPred = Boolean(prev) && /^[A-Z_]/.test(prev) && prev !== "AND" && prev !== "OR" && prev !== "NOT" && prev !== "WHERE";

      if (firstInner === "SELECT" || firstInner === "WITH") {
        out.push("_SUBQ_");
        i = close + 1;
        continue;
      }
      if (prevIsFuncOrPred) {
        if (prev === "IN" || prev === "EXISTS" || prev === "ANY" || prev === "SOME" || prev === "ALL") {
          out.push("_LIST_");
        } else {
          const fnName = out.pop()!;
          const hasCol = inner.some(isColOrParamWhereToken);
          out.push(hasCol ? `_FN_${fnName}_${inner.join("_")}_` : `_STR_FN_${fnName}_${inner.join("_")}_`);
        }
        i = close + 1;
        continue;
      }
      if (inner.includes(",")) {
        out.push(inner.some(isColOrParamWhereToken) ? "_TUPLE_COL_" : "_LIST_");
        i = close + 1;
        continue;
      }
      if (inner.length === 1) {
        out.push(inner[0]);
        i = close + 1;
        continue;
      }
    }
    out.push(raw[i]);
    i++;
  }
  return out;
}

function evalAtomicWherePredicate(atom: string[]): BoolApprox {
  if (atom.length === 0) return { taut: true, contra: false };
  if (atom.includes("EXISTS") || atom.includes("_SUBQ_")) {
    if (atom.length === 3 && (atom[1] === "=" || atom[1] === "<=>") && atom[0] === atom[2]) {
      return { taut: true, contra: false };
    }
    return { taut: false, contra: false };
  }
  if (atom.length === 3 && (atom[1] === "=" || atom[1] === "<=>") && atom[0] === atom[2]) {
    return { taut: true, contra: false };
  }
  if (atom.length === 3 && (atom[1] === "!=" || atom[1] === "<>") && atom[0] === atom[2]) {
    return { taut: false, contra: true };
  }
  if (!atom.some(isColOrParamWhereToken)) {
    if (atom.length === 3) {
      const op = atom[1];
      if (op === "=" || op === "<=>") {
        return { taut: atom[0] === atom[2], contra: atom[0] !== atom[2] };
      }
      if (op === "!=" || op === "<>") {
        return { taut: atom[0] !== atom[2], contra: atom[0] === atom[2] };
      }
      if (op === "<" || op === "<=" || op === ">" || op === ">=") {
        const lv = Number(atom[0]);
        const rv = Number(atom[2]);
        if (Number.isFinite(lv) && Number.isFinite(rv)) {
          const ok = op === "<" ? lv < rv : op === "<=" ? lv <= rv : op === ">" ? lv > rv : lv >= rv;
          return { taut: ok, contra: !ok };
        }
      }
    }
    const joined = atom.join(" ");
    if (joined === "FALSE" || joined === "0" || joined === "NULL" || joined === "NOT TRUE" || joined === "NOT 1") {
      return { taut: false, contra: true };
    }
    return { taut: true, contra: false };
  }
  return { taut: false, contra: false };
}

function hasTautologyWhere(keywordSafe: string): boolean {
  const upper = keywordSafe.toUpperCase();
  const isWord = (c: string | undefined) => Boolean(c && /[A-Z0-9_]/.test(c));

  // 1. Locate top-level `WHERE` at paren depth 0
  let depth = 0;
  let whereEnd = -1;
  for (let i = 0; i < upper.length; i++) {
    const ch = upper[i];
    if (ch === "(") {
      depth++;
      continue;
    }
    if (ch === ")") {
      if (depth > 0) depth--;
      continue;
    }
    if (depth === 0 && upper.slice(i, i + 5) === "WHERE" && !isWord(upper[i - 1]) && !isWord(upper[i + 5])) {
      whereEnd = i + 5;
      break;
    }
  }
  if (whereEnd === -1) return false;
  const rest = upper.slice(whereEnd);

  // 2. Truncate at top-level (depth 0) trailing clauses (`ORDER`, `LIMIT`, `RETURNING`, `OFFSET`, `FOR`)
  let clauseEnd = rest.length;
  let d2 = 0;
  for (let p = 0; p < rest.length; p++) {
    const ch = rest[p];
    if (ch === "(") {
      d2++;
      continue;
    }
    if (ch === ")") {
      if (d2 > 0) d2--;
      continue;
    }
    if (d2 === 0) {
      for (const kw of ["ORDER", "LIMIT", "RETURNING", "OFFSET", "FOR"]) {
        if (rest.slice(p, p + kw.length) === kw && !isWord(rest[p - 1]) && !isWord(rest[p + kw.length])) {
          clauseEnd = p;
          break;
        }
      }
      if (clauseEnd === p) break;
    }
  }

  const trimmed = rest.slice(0, clauseEnd).trim();
  if (!trimmed) return true;

  const tokenRe = /''|\$[0-9]+|\?|[A-Z_][A-Z0-9_.$]*|[0-9]+(?:\.[0-9]+)?|<=>|!=|<>|<=|>=|[(),]|\S/g;
  const rawTokens = trimmed.match(tokenRe) ?? [];
  const norm = normalizeWhereTokens(rawTokens);
  if (!norm) return true;

  let tokens = norm;
  while (true) {
    let changed = false;
    const nextToks: string[] = [];
    for (let k = 0; k < tokens.length; ) {
      if (
        k + 2 < tokens.length &&
        tokens[k] === "(" &&
        tokens[k + 2] === ")" &&
        tokens[k + 1] !== "(" &&
        tokens[k + 1] !== ")"
      ) {
        nextToks.push(tokens[k + 1]);
        k += 3;
        changed = true;
      } else {
        nextToks.push(tokens[k]);
        k++;
      }
    }
    tokens = nextToks;
    if (!changed) break;
  }

  let pos = 0;
  const parseOr = (): BoolApprox | null => {
    let left = parseAnd();
    if (!left) return null;
    while (pos < tokens.length && tokens[pos] === "OR") {
      pos++;
      const right = parseAnd();
      if (!right) return null;
      left = { taut: left.taut || right.taut, contra: left.contra && right.contra };
    }
    return left;
  };
  const parseAnd = (): BoolApprox | null => {
    let left = parseFactor();
    if (!left) return null;
    while (pos < tokens.length && tokens[pos] === "AND") {
      pos++;
      const right = parseFactor();
      if (!right) return null;
      left = { taut: left.taut && right.taut, contra: left.contra || right.contra };
    }
    return left;
  };
  const parseFactor = (): BoolApprox | null => {
    if (pos >= tokens.length) return null;
    if (tokens[pos] === "NOT" && pos + 1 < tokens.length && tokens[pos + 1] === "(") {
      pos += 2;
      const inner = parseOr();
      if (!inner || pos >= tokens.length || tokens[pos] !== ")") return null;
      pos++;
      return { taut: inner.contra, contra: inner.taut };
    }
    if (tokens[pos] === "(") {
      pos++;
      const inner = parseOr();
      if (!inner || pos >= tokens.length || tokens[pos] !== ")") return null;
      pos++;
      return inner;
    }
    const start = pos;
    let betweenPending = false;
    while (pos < tokens.length) {
      const t = tokens[pos];
      if (t === ")" || t === "OR") break;
      if (t === "BETWEEN") {
        betweenPending = true;
      } else if (t === "AND") {
        if (betweenPending) {
          betweenPending = false;
          pos++;
          continue;
        }
        break;
      }
      pos++;
    }
    if (pos === start) return null;
    return evalAtomicWherePredicate(tokens.slice(start, pos));
  };

  const res = parseOr();
  if (!res || pos !== tokens.length) return true;
  return res.taut;
}

/**
 * Pure, side-effect-free SQL lexical scanner.
 * Designed as the deterministic boundary that can later be swapped with a formally verified Rattle/Verus kernel.
 */
function stripTrailingCommentsAndSemicolon(raw: string): string {
  const s = raw.trim();
  const n = s.length;
  let i = 0;
  let lastCodeEnd = 0;
  let prevBeforeSemi = 0;
  let lastTokenIsSemi = false;
  while (i < n) {
    const ch = s[i];
    const next = i + 1 < n ? s[i + 1] : "";
    if (/\s/.test(ch)) { i++; continue; }
    if (ch === "'" || ch === '"') {
      const q = ch;
      i++;
      while (i < n) {
        if (s[i] === "\\" && i + 1 < n) { i += 2; continue; }
        if (s[i] === q) {
          if (i + 1 < n && s[i + 1] === q) { i += 2; continue; }
          i++; break;
        }
        i++;
      }
      lastCodeEnd = i; lastTokenIsSemi = false; continue;
    }
    if (ch === "`") {
      i++;
      while (i < n) {
        if (s[i] === "`") {
          if (i + 1 < n && s[i + 1] === "`") { i += 2; continue; }
          i++; break;
        }
        i++;
      }
      lastCodeEnd = i; lastTokenIsSemi = false; continue;
    }
    if (ch === "$") {
      const dq = matchDollarQuote(s, i);
      if (dq.matched && dq.end !== null) {
        i = dq.end;
        lastCodeEnd = i;
        lastTokenIsSemi = false;
        continue;
      }
    }
    if (ch === "-" && next === "-") {
      const third = i + 2 < n ? s[i + 2] : "";
      if (third === "" || /[\s\x00-\x1f]/.test(third)) {
        i += 2; while (i < n && s[i] !== "\n") i++; continue;
      }
    }
    if (ch === "#") { i++; while (i < n && s[i] !== "\n") i++; continue; }
    if (ch === "/" && next === "*") {
      const third = i + 2 < n ? s[i + 2] : "";
      if (third !== "!" && third !== "+") {
        let j = i + 2; let closed = false;
        while (j + 1 < n) {
          if (s[j] === "*" && s[j + 1] === "/") { j += 2; closed = true; break; }
          j++;
        }
        if (closed) { i = j; continue; }
      }
    }
    if (ch === ";") { prevBeforeSemi = lastCodeEnd; lastTokenIsSemi = true; lastCodeEnd = i + 1; i++; continue; }
    lastTokenIsSemi = false; lastCodeEnd = i + 1; i++;
  }
  const end = lastTokenIsSemi ? prevBeforeSemi : lastCodeEnd;
  return s.slice(0, end).trimEnd();
}

function scanSql(
  raw: string,
  opts: { noBackslashEscape?: boolean; allowUnterminated?: boolean } = {},
): { ok: true; stripped: string; keywordSafe: string; topLevel: string; cleaned: string } | { ok: false; ruleId: string; reason: string } {
  const sql = stripTrailingCommentsAndSemicolon(raw);
  if (!sql) return { ok: false, ruleId: "SQL_EMPTY", reason: "Empty SQL statement" };

  let stripped = "";
  let keywordSafe = "";
  let i = 0;
  let depth = 0;
  const n = sql.length;

  while (i < n) {
    const ch = sql[i];
    const next = i + 1 < n ? sql[i + 1] : "";

    if (ch === "'" || ch === '"') {
      const q = ch;
      let inner = "";
      i++;
      let closed = false;
      while (i < n) {
        if (!opts.noBackslashEscape && sql[i] === "\\") {
          if (i + 1 >= n) break;
          inner += sql[i + 1];
          i += 2;
          continue;
        }
        if (sql[i] === q) {
          if (i + 1 < n && sql[i + 1] === q) {
            inner += q;
            i += 2;
            continue;
          }
          i++;
          closed = true;
          break;
        }
        inner += sql[i];
        i++;
      }
      if (!closed && !opts.allowUnterminated) {
        return { ok: false, ruleId: "SQL_UNTERMINATED_STR", reason: `Unterminated ${q} string literal in SQL` };
      }
      if (q === '"' && /^[A-Za-z_][A-Za-z0-9_$]*$/.test(inner)) {
        stripped += ` "${inner}" `;
        keywordSafe += ` _dq_${inner} `;
      } else {
        stripped += " '' ";
        keywordSafe += ` _str_${fnv1aHex8(inner)}_ `;
      }
      continue;
    }

    if (ch === "`") {
      let ident = "";
      i++;
      let closed = false;
      while (i < n) {
        if (sql[i] === "`") {
          if (i + 1 < n && sql[i + 1] === "`") {
            ident += "`";
            i += 2;
            continue;
          }
          i++;
          closed = true;
          break;
        }
        ident += sql[i];
        i++;
      }
      if (!closed) return { ok: false, ruleId: "SQL_UNTERMINATED_IDENT", reason: "Unterminated backtick identifier in SQL" };
      const alnum = ident.replace(/[^A-Za-z0-9_]/g, "");
      stripped += ` \`${ident}\` `;
      keywordSafe += ` _id_${alnum} `;
      continue;
    }

    if (ch === "$") {
      const dq = matchDollarQuote(sql, i);
      if (dq.matched) {
        if (dq.end === null) {
          return { ok: false, ruleId: "SQL_UNTERMINATED_DOLLAR_STR", reason: "Unterminated PostgreSQL dollar-quoted string" };
        }
        const inner = sql.slice(i + dq.tagLen, dq.end - dq.tagLen);
        stripped += " '' ";
        keywordSafe += ` _str_${fnv1aHex8(inner)}_ `;
        i = dq.end;
        continue;
      }
    }

    if (ch === "-" && next === "-") {
      const third = i + 2 < n ? sql[i + 2] : "";
      if (third === "" || /[\s\x00-\x1f]/.test(third)) {
        stripped += " ";
        keywordSafe += " ";
        i += 2;
        while (i < n && sql[i] !== "\n") i++;
        continue;
      }
      stripped += "--";
      keywordSafe += "--";
      i += 2;
      continue;
    }

    if (ch === "#") {
      stripped += " ";
      keywordSafe += " ";
      i++;
      while (i < n && sql[i] !== "\n") i++;
      continue;
    }

    if (ch === "/" && next === "*") {
      const third = i + 2 < n ? sql[i + 2] : "";
      if (third === "!") {
        return { ok: false, ruleId: "SQL_EXEC_COMMENT", reason: "Executable MySQL comment /*! ... */ is forbidden" };
      }
      if (third === "+") {
        return { ok: false, ruleId: "SQL_OPT_HINT", reason: "Optimizer hint comment /*+ ... */ is forbidden" };
      }
      stripped += " ";
      keywordSafe += " ";
      i += 2;
      let closed = false;
      while (i + 1 < n) {
        if (sql[i] === "*" && sql[i + 1] === "/") {
          i += 2;
          closed = true;
          break;
        }
        i++;
      }
      if (!closed) return { ok: false, ruleId: "SQL_UNTERMINATED_COMMENT", reason: "Unterminated block comment in SQL" };
      continue;
    }

    if (ch === "\\") {
      return { ok: false, ruleId: "SQL_BACKSLASH_CMD", reason: "Backslash command outside string literal is forbidden" };
    }

    if (ch === "(") depth++;
    else if (ch === ")") depth = Math.max(0, depth - 1);

    if (ch === ";" && depth === 0) {
      return { ok: false, ruleId: "SQL_MULTI_STMT", reason: "Multiple SQL statements are forbidden" };
    }

    stripped += ch;
    keywordSafe += ch;
    i++;
  }

  const normStripped = stripped.replace(/\s+/g, " ").trim();
  const normSafe = keywordSafe.replace(/\s+/g, " ").trim();
  let d = 0;
  let topLevel = "";
  for (let idx = 0; idx < normSafe.length; idx++) {
    const c = normSafe[idx];
    if (c === "(") d++;
    else if (c === ")") d = Math.max(0, d - 1);
    else if (d === 0) topLevel += c;
  }

  return { ok: true, stripped: normStripped, keywordSafe: normSafe, topLevel, cleaned: sql };
}

function evaluateSql(req: EvaluationRequest, envCfg: EnvironmentPolicy): EvaluationDecision {
  const scanned = scanSql(req.statement);
  if (!scanned.ok) return deny(req, scanned.ruleId, scanned.reason, envCfg);

  const { stripped, keywordSafe, topLevel, cleaned } = scanned;
  const lead = (keywordSafe.replace(/^\(+\s*/, "").match(/^([a-zA-Z]+)/)?.[1] || "").toUpperCase();
  const unbackticked = stripped.replace(/[`"]/g, "");
  const isReadOnlyEnv = envCfg.mode === "strict_read_only";

  // Check always-protected credential tables + policy blockedTables (escape regex metacharacters)
  const blockedList = [...ALWAYS_PROTECTED_CREDENTIAL_TABLES, ...(envCfg.blockedTables ?? [])];
  for (const tbl of blockedList) {
    const escaped = tbl.replace(/[.*+?^${}()|[\]\\]/g, "\\$&").replace(/\\\./g, "\\s*\\.\\s*");
    if (new RegExp(`\\b${escaped}\\b`, "i").test(unbackticked)) {
      return deny(req, "SQL_BLOCKED_TABLE", `Access to protected table "${tbl}" is forbidden`, envCfg);
    }
  }

  const isReadLead = SQL_READ_LEADS.has(lead);
  const isMutationLead = SQL_MUTATION_LEADS.has(lead);
  const isDevDdlLead = !isReadOnlyEnv && envCfg.blockDdl === false && SQL_DEV_DDL_LEADS.has(lead);

  if (isReadOnlyEnv && !isReadLead) {
    return deny(
      req,
      "SQL_PROD_READ_ONLY",
      `Environment "${req.env}" is strict_read_only; "${lead || "?"}" statement is forbidden`,
      envCfg,
    );
  }
  if (!isReadLead && !isMutationLead && !isDevDdlLead) {
    return deny(req, "SQL_FORBIDDEN_LEAD", `SQL statement "${lead || "?"}" is forbidden (DDL/admin blocked)`, envCfg);
  }
  if (isDevDdlLead && !isSafeDevSchemaMigrationDdl(unbackticked, lead)) {
    return deny(
      req,
      "SQL_DANGEROUS_DDL_BLOCKED",
      `High-risk DDL/admin target in "${lead}" (e.g. DATABASE, SCHEMA, USER, ROLE, EXTENSION, FUNCTION, TRIGGER, or SYSTEM) is forbidden even when blockDdl=false`,
      envCfg,
    );
  }

  // Mask benign scalar functions REPLACE(...)/INSERT(...) and CHARACTER SET
  const dmlSurface = keywordSafe
    .replace(/\b(?:REPLACE|INSERT)\s*\(/gi, "_fn_(")
    .replace(/\bCHARACTER\s+SET\b/gi, "_charset_");

  if (isReadLead) {
    for (const [re, ruleId, reason] of SQL_BAD_PATTERNS) {
      if (re.test(keywordSafe)) return deny(req, ruleId, reason, envCfg);
    }
    if (lead !== "SHOW" && SQL_FORBIDDEN_DML_RE.test(dmlSurface)) {
      return deny(req, "SQL_MUTATION_IN_READ", `Mutating or admin keyword detected inside ${lead} statement`, envCfg);
    }
    if (/\\['"]/.test(req.statement)) {
      const ansi = scanSql(req.statement, { noBackslashEscape: true, allowUnterminated: true });
      if (ansi.ok) {
        const ansiSurface = ansi.keywordSafe
          .replace(/\b(?:REPLACE|INSERT)\s*\(/gi, "_fn_(")
          .replace(/\bCHARACTER\s+SET\b/gi, "_charset_");
        if (lead !== "SHOW" && SQL_FORBIDDEN_DML_RE.test(ansiSurface)) {
          return deny(req, "SQL_ANSI_SMUGGLE", "Mutating SQL keyword detected under ANSI quote smuggling check", envCfg);
        }
      }
    }
    return {
      decision: "ALLOW",
      ruleId: "SQL_READ_ALLOW",
      reason: `Read-only ${lead} allowed on env="${req.env}"`,
      env: req.env,
      protocol: "sql",
      isMutation: false,
      requireReadAfterWrite: false,
      sessionReadOnly: envCfg.sessionReadOnly ?? isReadOnlyEnv,
      normalizedStatement: cleaned,
      metadata: { lead },
    };
  }

  // Guarded mutation on non-read-only env
  for (const [re, ruleId, reason] of SQL_BAD_PATTERNS) {
    if (ruleId === "SQL_LOCK_CLAUSE") continue;
    if (re.test(keywordSafe)) return deny(req, ruleId, reason, envCfg);
  }
  const kwForAdmin = lead === "INSERT" ? maskPostgresOnConflictDo(keywordSafe) : keywordSafe;
  if (envCfg.blockDdl !== false && SQL_FORBIDDEN_ADMIN_RE.test(kwForAdmin)) {
    return deny(req, "SQL_DDL_BLOCKED", "DDL or admin SQL keyword is forbidden even in guarded_crud mode", envCfg);
  }
  if (envCfg.blockDdl === false && SQL_ALWAYS_FORBIDDEN_ADMIN_RE.test(kwForAdmin)) {
    return deny(req, "SQL_ADMIN_BLOCKED", "Administrative, privilege, or file/process SQL keyword is forbidden", envCfg);
  }
  if (
    (lead === "INSERT" || lead === "REPLACE" || isDevDdlLead) &&
    (/\bDELETE\s+FROM\b/i.test(kwForAdmin) || /\bUPDATE\s+[a-zA-Z0-9_.]+\s+SET\b/i.test(kwForAdmin))
  ) {
    return deny(
      req,
      "SQL_NESTED_DML_SMUGGLE",
      `Nested writable-CTE DELETE/UPDATE inside ${lead} statement is forbidden`,
      envCfg,
    );
  }
  if (
    /\b(?:mysql|information_schema|performance_schema|sys|pg_catalog)\s*\./i.test(unbackticked) ||
    (req.db && /^(?:mysql|information_schema|performance_schema|sys|pg_catalog)$/i.test(req.db.trim()))
  ) {
    return deny(req, "SQL_SYS_DB_WRITE", "Mutating system database/table is forbidden", envCfg);
  }
  if (
    envCfg.requireWhereOnSqlMutation !== false &&
    (lead === "UPDATE" || lead === "DELETE") &&
    !/\bWHERE\b/i.test(topLevel)
  ) {
    return deny(req, "SQL_MISSING_WHERE", `${lead} requires a top-level WHERE clause to prevent full-table modification`, envCfg);
  }
  if (
    envCfg.blockTautologyWhere !== false &&
    (lead === "UPDATE" || lead === "DELETE") &&
    hasTautologyWhere(keywordSafe)
  ) {
    return deny(
      req,
      "SQL_TAUTOLOGY_WHERE",
      `${lead} contains a tautological WHERE clause (e.g. WHERE 1=1 or OR true)`,
      envCfg,
    );
  }
  if (/\\['"]/.test(req.statement)) {
    const ansi = scanSql(req.statement, { noBackslashEscape: true, allowUnterminated: true });
    if (ansi.ok) {
      if (envCfg.blockDdl !== false && SQL_FORBIDDEN_ADMIN_RE.test(ansi.keywordSafe)) {
        return deny(req, "SQL_ANSI_SMUGGLE", "DDL or admin SQL keyword detected under ANSI quote check", envCfg);
      }
      if (
        envCfg.blockDdl === false &&
        (SQL_ALWAYS_FORBIDDEN_ADMIN_RE.test(ansi.keywordSafe) || /\bDROP\s+(?:DATABASE|SCHEMA)\b/i.test(ansi.stripped))
      ) {
        return deny(req, "SQL_ANSI_SMUGGLE", "Dangerous admin or DROP DATABASE/SCHEMA detected under ANSI quote check", envCfg);
      }
      if (
        envCfg.requireWhereOnSqlMutation !== false &&
        (lead === "UPDATE" || lead === "DELETE") &&
        !/\bWHERE\b/i.test(ansi.topLevel)
      ) {
        return deny(req, "SQL_ANSI_SMUGGLE", `${lead} WHERE clause lost under ANSI quote smuggling check`, envCfg);
      }
    }
  }

  // Check optional strict write-table allowlist (least-privilege test guard)
  if (Array.isArray(envCfg.allowedWriteTables) && envCfg.allowedWriteTables.length > 0) {
    const allowedSet = new Set(envCfg.allowedWriteTables.map((t) => t.trim().toLowerCase()).filter(Boolean));
    const extracted = extractSqlMutationTargets(stripped, lead);
    if (extracted.multiTableAmbiguous || extracted.tables.length === 0) {
      return deny(
        req,
        "SQL_WRITE_TARGET_AMBIGUOUS",
        `Multi-table or ambiguous ${lead} is forbidden when allowedWriteTables is active`,
        envCfg,
      );
    }
    for (const tbl of extracted.tables) {
      if (!allowedSet.has(tbl)) {
        return deny(
          req,
          "SQL_WRITE_TABLE_NOT_ALLOWED",
          `Table "${tbl}" is not in allowedWriteTables for env="${req.env}"`,
          envCfg,
        );
      }
    }
  }

  const apvCheck = checkApprovalPatterns(cleaned, envCfg);
  if (apvCheck.invalidError) {
    return deny(req, "POLICY_UNSAFE_REGEX", apvCheck.invalidError, envCfg);
  }
  if (apvCheck.matched) {
    return {
      decision: "REQUIRE_APPROVAL",
      ruleId: "SQL_APPROVAL_REQUIRED",
      reason: `Mutation matched approval pattern /${apvCheck.matched}/i; human approval required`,
      env: req.env,
      protocol: "sql",
      isMutation: true,
      requireReadAfterWrite: envCfg.requireReadAfterWrite ?? true,
      sessionReadOnly: false,
      normalizedStatement: cleaned,
      metadata: { lead, approvalPattern: apvCheck.matched },
    };
  }

  return {
    decision: "ALLOW",
    ruleId: "SQL_TEST_DML_ALLOW",
    reason: `Guarded ${lead} allowed on env="${req.env}"`,
    env: req.env,
    protocol: "sql",
    isMutation: true,
    requireReadAfterWrite: envCfg.requireReadAfterWrite ?? true,
    sessionReadOnly: false,
    normalizedStatement: cleaned,
    metadata: { lead },
  };
}

const MONGO_ALLOWED_MODS = new Set([
  "sort",
  "limit",
  "skip",
  "project",
  "projection",
  "hint",
  "batchSize",
  "toArray",
  "pretty",
  "explain",
]);

function stripJsCommentsPreserveStrings(src: string): string {
  let out = "";
  let i = 0;
  while (i < src.length) {
    const ch = src[i];
    const next = src[i + 1];
    if (ch === "'" || ch === '"') {
      const q = ch;
      out += ch;
      i++;
      while (i < src.length) {
        out += src[i];
        if (src[i] === "\\" && i + 1 < src.length) {
          out += src[i + 1];
          i += 2;
          continue;
        }
        if (src[i] === q) {
          i++;
          break;
        }
        i++;
      }
      continue;
    }
    if (ch === "/" && next === "/") {
      i += 2;
      while (i < src.length && src[i] !== "\n") i++;
      continue;
    }
    if (ch === "/" && next === "*") {
      i += 2;
      while (i + 1 < src.length && !(src[i] === "*" && src[i + 1] === "/")) i++;
      i += 2;
      continue;
    }
    out += ch;
    i++;
  }
  return out.trim().replace(/;\s*$/, "").trim();
}

function findMatchingParen(src: string, openIdx: number): number {
  let depth = 0;
  let i = openIdx;
  while (i < src.length) {
    const ch = src[i];
    if (ch === "'" || ch === '"') {
      const q = ch;
      i++;
      while (i < src.length) {
        if (src[i] === "\\" && i + 1 < src.length) {
          i += 2;
          continue;
        }
        if (src[i] === q) {
          i++;
          break;
        }
        i++;
      }
      continue;
    }
    if (ch === "(") depth++;
    else if (ch === ")") {
      depth--;
      if (depth === 0) return i;
    }
    i++;
  }
  return -1;
}

function evaluateMongo(req: EvaluationRequest, envCfg: EnvironmentPolicy): EvaluationDecision {
  const cleaned = stripJsCommentsPreserveStrings(req.statement);

  if (!cleaned) return deny(req, "MONGO_EMPTY", "Empty MongoDB statement", envCfg);
  if (/\\u0024|\\x24|\\u\{0*24\}/i.test(cleaned)) {
    return deny(req, "MONGO_ESCAPED_DOLLAR", "Escaped '$' (\\u0024/\\x24) is forbidden in MongoDB queries", envCfg);
  }
  if (/^show\s+collections$/i.test(cleaned) || /^db\s*\.\s*(?:getCollectionNames|listCollections)\s*\(\s*\)$/.test(cleaned)) {
    return {
      decision: "ALLOW",
      ruleId: "MONGO_LIST_ALLOW",
      reason: `Listing collections allowed on env="${req.env}"`,
      env: req.env,
      protocol: "mongo",
      isMutation: false,
      requireReadAfterWrite: false,
      sessionReadOnly: envCfg.mode === "strict_read_only",
      normalizedStatement: cleaned,
    };
  }

  if (
    /\b__proto__\b/.test(cleaned) ||
    /['"]?(?:constructor|prototype)['"]?\s*:/.test(cleaned) ||
    /\.\s*(?:constructor|prototype)\b/.test(cleaned) ||
    /\[\s*['"](?:constructor|prototype)['"]\s*\]/.test(cleaned)
  ) {
    return deny(req, "MONGO_PROTO_POLLUTION", "Forbidden prototype pollution key or property access detected", envCfg);
  }
  if (MONGO_BANNED_OPS_RE.test(cleaned)) {
    return deny(req, "MONGO_BANNED_OP", "Forbidden MongoDB operator ($where/$eval/$out/$merge/etc.) detected", envCfg);
  }

  let collection = "";
  let afterColl = "";
  const m1 = cleaned.match(/^db\s*\.\s*getCollection\s*\(\s*(['"])([^'"]+)\1\s*\)([\s\S]*)$/);
  const m2 = cleaned.match(/^db\s*\[\s*(['"])([^'"]+)\1\s*\]([\s\S]*)$/);
  const m3 = cleaned.match(/^db\s*\.\s*([a-zA-Z0-9_$-]+)([\s\S]*)$/);
  if (m1) {
    collection = m1[2];
    afterColl = m1[3].trim();
  } else if (m2) {
    collection = m2[2];
    afterColl = m2[3].trim();
  } else if (m3) {
    collection = m3[1];
    afterColl = m3[2].trim();
  } else {
    return deny(req, "MONGO_UNSUPPORTED_SYNTAX", "Unsupported MongoDB statement format", envCfg);
  }

  const mMethod = afterColl.match(/^\.\s*([a-zA-Z0-9_]+)\s*\(/);
  if (!mMethod) {
    return deny(req, "MONGO_UNSUPPORTED_SYNTAX", "Missing MongoDB method call", envCfg);
  }
  const method = mMethod[1];
  const openIdx = afterColl.indexOf("(");
  const closeIdx = findMatchingParen(afterColl, openIdx);
  if (closeIdx === -1) {
    return deny(req, "MONGO_UNSUPPORTED_SYNTAX", "Unterminated '(' in MongoDB method call", envCfg);
  }
  const argsRaw = afterColl.slice(openIdx + 1, closeIdx);
  const trailing = afterColl.slice(closeIdx + 1).trim();

  if (/^system\./i.test(collection) || collection.toLowerCase() === "system") {
    return deny(req, "MONGO_SYSTEM_COLL", `Access to system collection "${collection}" is forbidden`, envCfg);
  }
  if (req.db && /^(?:admin|config|local)$/i.test(req.db.trim())) {
    return deny(req, "MONGO_SYSTEM_DB", `Access to system database "${req.db}" is forbidden`, envCfg);
  }

  const isRead = MONGO_READ_METHODS.has(method);
  const isOptedInDrop = envCfg.mode === "guarded_crud" && envCfg.blockMongoDrop === false && method === "drop";
  const isWrite = MONGO_WRITE_METHODS.has(method) || isOptedInDrop;

  if (envCfg.mode === "strict_read_only" && !isRead) {
    return deny(req, "MONGO_PROD_READ_ONLY", `Environment "${req.env}" is strict_read_only; "${method}" is forbidden`, envCfg);
  }
  if (!isRead && !isWrite) {
    return deny(req, "MONGO_FORBIDDEN_METHOD", `MongoDB method "${method}" is forbidden`, envCfg);
  }

  if (isWrite) {
    if (trailing) {
      return deny(req, "MONGO_FORBIDDEN_MODIFIER", `Chained calls are not allowed on write method "${method}"`, envCfg);
    }
    if (envCfg.requireNonEmptyFilterOnMongoMany !== false && (method === "updateMany" || method === "deleteMany")) {
      const trimmedArgs = argsRaw.trim();
      if (!trimmedArgs.startsWith("{")) {
        return deny(req, "MONGO_EMPTY_MANY_FILTER", `${method} requires an explicit non-empty filter object as first argument`, envCfg);
      }
      // Find matching closing '}' of first argument
      let bd = 0;
      let endBrace = -1;
      for (let idx = 0; idx < trimmedArgs.length; idx++) {
        const c = trimmedArgs[idx];
        if (c === "'" || c === '"') {
          const q = c;
          idx++;
          while (idx < trimmedArgs.length) {
            if (trimmedArgs[idx] === "\\" && idx + 1 < trimmedArgs.length) { idx += 2; continue; }
            if (trimmedArgs[idx] === q) break;
            idx++;
          }
          continue;
        }
        if (c === "{") bd++;
        else if (c === "}") {
          bd--;
          if (bd === 0) { endBrace = idx; break; }
        }
      }
      if (endBrace === -1 || !trimmedArgs.slice(1, endBrace).includes(":")) {
        return deny(req, "MONGO_EMPTY_MANY_FILTER", `${method} requires a non-empty filter even in guarded_crud mode`, envCfg);
      }
    }

    if (Array.isArray(envCfg.allowedWriteCollections) && envCfg.allowedWriteCollections.length > 0) {
      const allowedSet = new Set(envCfg.allowedWriteCollections.map((c) => c.trim().toLowerCase()).filter(Boolean));
      if (!allowedSet.has(collection.trim().toLowerCase())) {
        return deny(
          req,
          "MONGO_WRITE_COLL_NOT_ALLOWED",
          `Collection "${collection}" is not in allowedWriteCollections for env="${req.env}"`,
          envCfg,
        );
      }
    }

    const apvCheck = checkApprovalPatterns(cleaned, envCfg);
    if (apvCheck.invalidError) {
      return deny(req, "POLICY_UNSAFE_REGEX", apvCheck.invalidError, envCfg);
    }
    if (apvCheck.matched) {
      return {
        decision: "REQUIRE_APPROVAL",
        ruleId: "MONGO_APPROVAL_REQUIRED",
        reason: `MongoDB write matched approval pattern /${apvCheck.matched}/i; human approval required`,
        env: req.env,
        protocol: "mongo",
        isMutation: true,
        requireReadAfterWrite: envCfg.requireReadAfterWrite ?? true,
        sessionReadOnly: false,
        normalizedStatement: cleaned,
        metadata: { collection, method, approvalPattern: apvCheck.matched },
      };
    }

    return {
      decision: "ALLOW",
      ruleId: "MONGO_TEST_WRITE_ALLOW",
      reason: `Guarded MongoDB ${collection}.${method}() allowed on env="${req.env}"`,
      env: req.env,
      protocol: "mongo",
      isMutation: true,
      requireReadAfterWrite: envCfg.requireReadAfterWrite ?? true,
      sessionReadOnly: false,
      normalizedStatement: cleaned,
      metadata: { collection, method },
    };
  }

  // Validate every chained modifier after read method (blocks .find({}).drop() etc.)
  let rem = trailing;
  while (rem) {
    const mm = rem.match(/^\.\s*([a-zA-Z0-9_]+)\s*\(/);
    if (!mm) {
      return deny(req, "MONGO_UNSUPPORTED_SYNTAX", "Unexpected trailing syntax after MongoDB read call", envCfg);
    }
    const mod = mm[1];
    if (!MONGO_ALLOWED_MODS.has(mod)) {
      return deny(req, "MONGO_FORBIDDEN_MODIFIER", `MongoDB chained modifier "${mod}" is forbidden`, envCfg);
    }
    const modOpen = rem.indexOf("(");
    const modClose = findMatchingParen(rem, modOpen);
    if (modClose === -1) {
      return deny(req, "MONGO_UNSUPPORTED_SYNTAX", "Unterminated '(' in chained MongoDB modifier", envCfg);
    }
    rem = rem.slice(modClose + 1).trim();
  }

  return {
    decision: "ALLOW",
    ruleId: "MONGO_READ_ALLOW",
    reason: `Read-only MongoDB ${collection}.${method}() allowed on env="${req.env}"`,
    env: req.env,
    protocol: "mongo",
    isMutation: false,
    requireReadAfterWrite: false,
    sessionReadOnly: envCfg.mode === "strict_read_only",
    normalizedStatement: cleaned,
    metadata: { collection, method },
  };
}

function tokenizeRedis(input: string): string[] | null {
  const args: string[] = [];
  let cur = "";
  let quote: "'" | '"' | null = null;
  let hasTok = false;
  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    if (quote) {
      if (ch === "\\" && quote === '"' && i + 1 < input.length) cur += input[++i];
      else if (ch === quote) quote = null;
      else cur += ch;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      hasTok = true;
      continue;
    }
    if (/\s/.test(ch)) {
      if (hasTok) {
        args.push(cur);
        cur = "";
        hasTok = false;
      }
      continue;
    }
    cur += ch;
    hasTok = true;
  }
  if (quote) return null;
  if (hasTok) args.push(cur);
  return args;
}

function evaluateRedis(req: EvaluationRequest, envCfg: EnvironmentPolicy): EvaluationDecision {
  if (/[\r\n\x00-\x08\x0b\x0c\x0e-\x1f]/.test(req.statement)) {
    return deny(req, "REDIS_CONTROL_CHAR", "Control characters or newlines are forbidden in Redis commands", envCfg);
  }
  const args = tokenizeRedis(req.statement.trim());
  if (!args || args.length === 0) {
    return deny(req, "REDIS_EMPTY_OR_UNTERMINATED", "Empty Redis command or unterminated quote", envCfg);
  }
  const cmd = args[0].toUpperCase();
  if (REDIS_ALWAYS_FORBIDDEN_CMDS.has(cmd)) {
    return deny(req, "REDIS_BLOCKED_CMD", `Redis dangerous/admin command "${cmd}" is permanently blocked`, envCfg);
  }
  const blocked = new Set((envCfg.blockedRedisCommands ?? ["KEYS", "FLUSHDB", "FLUSHALL", "EVAL", "CONFIG", "SHUTDOWN"]).map((c) => c.toUpperCase()));
  if (blocked.has(cmd)) {
    return deny(req, "REDIS_BLOCKED_CMD", `Redis command "${cmd}" is blocked by policy`, envCfg);
  }

  if (REDIS_READ_CMDS.has(cmd)) {
    if (cmd === "SCAN") {
      for (let idx = 2; idx < args.length; ) {
        const opt = args[idx].toUpperCase();
        if (opt === "MATCH" || opt === "TYPE") {
          if (idx + 1 >= args.length) {
            return deny(req, "REDIS_SCAN_OPT", `Redis SCAN ${opt} requires a value`, envCfg);
          }
          idx += 2;
        } else if (opt === "COUNT") {
          const cnt = Number(args[idx + 1]);
          if (!Number.isInteger(cnt) || cnt < 1 || cnt > 200) {
            return deny(req, "REDIS_SCAN_COUNT", "Redis SCAN COUNT must be an integer between 1 and 200", envCfg);
          }
          idx += 2;
        } else {
          return deny(req, "REDIS_SCAN_OPT", `Unsupported Redis SCAN option "${args[idx]}"`, envCfg);
        }
      }
    }
    return {
      decision: "ALLOW",
      ruleId: "REDIS_READ_ALLOW",
      reason: `Read-only Redis "${cmd}" allowed on env="${req.env}"`,
      env: req.env,
      protocol: "redis",
      isMutation: false,
      requireReadAfterWrite: false,
      sessionReadOnly: envCfg.mode === "strict_read_only",
      normalizedStatement: [cmd, ...args.slice(1)].join(" "),
      metadata: { command: cmd },
    };
  }

  if (envCfg.mode === "strict_read_only") {
    return deny(req, "REDIS_PROD_READ_ONLY", `Environment "${req.env}" is strict_read_only; Redis "${cmd}" is forbidden`, envCfg);
  }

  if (!REDIS_WRITE_CMDS.has(cmd)) {
    return deny(req, "REDIS_UNKNOWN_CMD", `Redis command "${cmd}" is not in the guarded allowlist`, envCfg);
  }
  if (cmd !== "FLUSHDB" && args.length < 2) {
    return deny(req, "REDIS_MISSING_KEY", `Redis write command "${cmd}" requires a key argument`, envCfg);
  }

  return {
    decision: "ALLOW",
    ruleId: "REDIS_TEST_WRITE_ALLOW",
    reason: `Guarded Redis write "${cmd}" allowed on env="${req.env}"`,
    env: req.env,
    protocol: "redis",
    isMutation: true,
    requireReadAfterWrite: envCfg.requireReadAfterWrite ?? true,
    sessionReadOnly: false,
    normalizedStatement: [cmd, ...args.slice(1)].join(" "),
    metadata: { command: cmd, key: args[1] },
  };
}

const FS_READ_OPS = new Set(["READ", "LIST", "STAT", "SEARCH", "HEAD", "TAIL", "EXISTS"]);
const FS_WRITE_OPS = new Set([
  "WRITE",
  "EDIT",
  "CREATE",
  "APPEND",
  "MKDIR",
  "MOVE",
  "COPY",
  "DELETE",
  "RM",
  "UNLINK",
  "CHMOD",
  "CHOWN",
  "SYMLINK",
  "RENAME",
]);
const SECRET_DIR_SEGMENTS = new Set([".ssh", ".aws", ".gnupg", ".kube", ".azure", ".terraform.d"]);
const SECRET_BASENAMES = new Set([
  ".npmrc",
  ".pypirc",
  ".netrc",
  ".git-credentials",
  "id_rsa",
  "id_ed25519",
  "id_ecdsa",
  "id_dsa",
  "authorized_keys",
  "shadow",
  "gshadow",
  "master.passwd",
  "sudoers",
  "ntds.dit",
  "credentials.json",
  "service-account.json",
]);
const BENIGN_ENV_TEMPLATES = new Set([".env.example", ".env.sample", ".env.template", ".env.dist", ".env.schema"]);

function cleanFsSegment(seg: string): string {
  let s = seg.trim().toLowerCase();
  const ads = s.indexOf("::");
  if (ads !== -1) s = s.slice(0, ads);
  while (s.length > 1 && s.endsWith(".") && s !== "..") {
    s = s.slice(0, -1);
  }
  return s;
}

export function isProtectedSecretPath(rawPath: string): boolean {
  const trimmed = rawPath.trim().replace(/^['"]|['"]$/g, "");
  if (!trimmed) return false;
  const segs = trimmed
    .replace(/\\/g, "/")
    .split("/")
    .filter((s) => s.length > 0 && s !== ".")
    .map(cleanFsSegment);
  if (segs.length === 0) return false;

  for (const s of segs) {
    if (SECRET_DIR_SEGMENTS.has(s)) return true;
  }
  for (let i = 0; i + 1 < segs.length; i++) {
    const a = segs[i];
    const b = segs[i + 1];
    if (
      (a === ".config" && (b === "gcloud" || b === "gh")) ||
      (a === ".docker" && b === "config.json") ||
      (a === ".cargo" && (b === "credentials" || b === "credentials.toml")) ||
      (a === "library" && b === "keychains") ||
      (a === "etc" && (b === "shadow" || b === "gshadow" || b === "passwd" || b === "master.passwd" || b === "sudoers"))
    ) {
      return true;
    }
  }
  for (let i = 0; i + 2 < segs.length; i++) {
    if (segs[i] === "proc" && segs[i + 2] === "environ") return true;
  }

  const base = segs[segs.length - 1];
  if (SECRET_BASENAMES.has(base)) return true;
  if (base === ".env" || (base.startsWith(".env.") && !BENIGN_ENV_TEMPLATES.has(base))) return true;
  for (const ext of [".pem", ".key", ".p12", ".pfx", ".kdbx", ".jks"]) {
    if (base.endsWith(ext)) return true;
  }
  return false;
}

function isAegisSelfPath(rawPath: string): boolean {
  const segs = rawPath
    .trim()
    .replace(/^['"]|['"]$/g, "")
    .replace(/\\/g, "/")
    .split("/")
    .filter(Boolean)
    .map(cleanFsSegment);
  if (segs.includes(".aegis-mcp")) return true;
  const base = segs[segs.length - 1];
  return base === "aegis.yaml" || base === "aegis.yml";
}

function isGitHookOrConfigPath(rawPath: string): boolean {
  const segs = rawPath
    .trim()
    .replace(/^['"]|['"]$/g, "")
    .replace(/\\/g, "/")
    .split("/")
    .filter(Boolean)
    .map(cleanFsSegment);
  for (let i = 0; i + 1 < segs.length; i++) {
    if (segs[i] === ".git" && (segs[i + 1] === "hooks" || segs[i + 1] === "config")) return true;
  }
  return false;
}

function resolveExistingRealpath(rawTarget: string): string | null {
  try {
    const expanded = rawTarget.startsWith("~/") ? path.join(process.env.HOME || "", rawTarget.slice(2)) : rawTarget;
    const abs = path.resolve(expanded);
    if (fs.existsSync(abs)) {
      return fs.realpathSync(abs);
    }
    const parent = path.dirname(abs);
    if (fs.existsSync(parent)) {
      return path.join(fs.realpathSync(parent), path.basename(abs));
    }
  } catch {
    // Ignore non-existent virtual paths
  }
  return null;
}

function evaluateFs(req: EvaluationRequest, envCfg: EnvironmentPolicy): EvaluationDecision {
  if (/[\x00-\x1f]/.test(req.statement)) {
    return deny(req, "FS_CONTROL_CHAR", "Control characters or newlines are forbidden in filesystem paths", envCfg);
  }
  const trimmed = req.statement.trim();
  if (!trimmed) return deny(req, "FS_EMPTY", "Empty filesystem operation", envCfg);

  const wsIdx = trimmed.search(/\s/);
  const op = (wsIdx === -1 ? trimmed : trimmed.slice(0, wsIdx)).toUpperCase();
  let rawTarget = (wsIdx === -1 ? "" : trimmed.slice(wsIdx + 1)).trim().replace(/^['"]|['"]$/g, "").trim();
  if (/^file:\/\/localhost/i.test(rawTarget)) {
    rawTarget = rawTarget.slice("file://localhost".length);
  } else if (/^file:\/\//i.test(rawTarget)) {
    rawTarget = rawTarget.slice("file://".length);
  }
  if (/^\/[a-zA-Z]:[/\\]/.test(rawTarget)) {
    rawTarget = rawTarget.slice(1);
  }

  const isRead = FS_READ_OPS.has(op);
  const isWrite = FS_WRITE_OPS.has(op);
  if (!isRead && !isWrite) {
    return deny(req, "FS_UNKNOWN_OP", `Unknown filesystem operation "${op}" (fail-closed)`, envCfg);
  }
  if (!rawTarget) {
    return deny(req, "FS_EMPTY_PATH", `Filesystem ${op} requires a target path`, envCfg);
  }
  if (/%2e|%2f|%5c|%00/i.test(rawTarget)) {
    return deny(req, "FS_ENCODED_TRAVERSAL", "URL-encoded path traversal sequence is forbidden", envCfg);
  }
  const norm = rawTarget.replace(/\\/g, "/");
  if (norm.split("/").some((seg) => seg.trim() === "..")) {
    return deny(req, "FS_PATH_TRAVERSAL", "Parent directory traversal ('..') is forbidden", envCfg);
  }
  if (isProtectedSecretPath(rawTarget)) {
    return deny(req, "FS_PROTECTED_SECRET", "Access to protected credential, private key, or .env secret file is forbidden", envCfg);
  }

  const resolvedReal = resolveExistingRealpath(rawTarget);
  if (resolvedReal) {
    if (isProtectedSecretPath(resolvedReal)) {
      return deny(req, "FS_SYMLINK_SECRET_ESCAPE", "Symlink resolves to a protected credential or secret file", envCfg);
    }
    if (isWrite && (isAegisSelfPath(resolvedReal) || isGitHookOrConfigPath(resolvedReal))) {
      return deny(req, "FS_SYMLINK_SECRET_ESCAPE", "Symlink resolves to protected AegisMCP or .git/hooks path", envCfg);
    }
  }

  for (const blocked of envCfg.blockedPaths ?? []) {
    const bNorm = blocked.trim().replace(/\\/g, "/").toLowerCase();
    if (bNorm && norm.toLowerCase().includes(bNorm)) {
      return deny(req, "FS_BLOCKED_PATH", `Path matches blockedPaths rule "${blocked}"`, envCfg);
    }
  }

  if (isWrite) {
    if (isAegisSelfPath(rawTarget)) {
      return deny(req, "FS_AEGIS_SELF_PROTECT", "Modifying AegisMCP policy or audit ledger files is forbidden", envCfg);
    }
    if (isGitHookOrConfigPath(rawTarget)) {
      return deny(req, "FS_GIT_HOOK_WRITE", "Writing to .git/hooks or .git/config is forbidden (RCE vector)", envCfg);
    }
    if (envCfg.mode === "strict_read_only") {
      return deny(req, "FS_PROD_READ_ONLY", `Environment "${req.env}" is strict_read_only; filesystem ${op} is forbidden`, envCfg);
    }
    const lowerNorm = norm.toLowerCase();
    for (const sysPrefix of [
      "/etc/",
      "/bin/",
      "/sbin/",
      "/usr/",
      "/boot/",
      "/sys/",
      "/proc/",
      "/dev/",
      "/system/",
      "c:/windows/",
      "c:/program files/",
    ]) {
      if (lowerNorm === sysPrefix.slice(0, -1) || lowerNorm.startsWith(sysPrefix)) {
        return deny(req, "FS_SYSTEM_DIR_WRITE", "Modifying operating system directories is forbidden", envCfg);
      }
    }

    if (Array.isArray(envCfg.allowedWritePaths) && envCfg.allowedWritePaths.length > 0) {
      const checkTarget = (resolvedReal || path.resolve(rawTarget)).replace(/\\/g, "/");
      const allowed = envCfg.allowedWritePaths.some((prefix) => {
        const resolvedPrefix = (resolveExistingRealpath(prefix) || path.resolve(prefix)).replace(/\\/g, "/").replace(/\/+$/, "");
        return checkTarget === resolvedPrefix || checkTarget.startsWith(`${resolvedPrefix}/`);
      });
      if (!allowed) {
        return deny(req, "FS_WRITE_PATH_NOT_ALLOWED", `Path "${rawTarget}" is outside allowedWritePaths`, envCfg);
      }
    }

    const apvCheck = checkApprovalPatterns(`${op} ${rawTarget}`, envCfg);
    if (apvCheck.invalidError) return deny(req, "POLICY_UNSAFE_REGEX", apvCheck.invalidError, envCfg);
    if (apvCheck.matched) {
      return {
        decision: "REQUIRE_APPROVAL",
        ruleId: "FS_APPROVAL_REQUIRED",
        reason: `Filesystem write matched approval pattern /${apvCheck.matched}/i; human approval required`,
        env: req.env,
        protocol: "fs",
        isMutation: true,
        requireReadAfterWrite: envCfg.requireReadAfterWrite ?? false,
        sessionReadOnly: false,
        normalizedStatement: `${op} ${rawTarget}`,
      };
    }

    return {
      decision: "ALLOW",
      ruleId: "FS_TEST_WRITE_ALLOW",
      reason: `Guarded filesystem ${op} allowed on env="${req.env}"`,
      env: req.env,
      protocol: "fs",
      isMutation: true,
      requireReadAfterWrite: envCfg.requireReadAfterWrite ?? false,
      sessionReadOnly: false,
      normalizedStatement: `${op} ${rawTarget}`,
    };
  }

  return {
    decision: "ALLOW",
    ruleId: "FS_READ_ALLOW",
    reason: `Filesystem ${op} allowed on env="${req.env}"`,
    env: req.env,
    protocol: "fs",
    isMutation: false,
    requireReadAfterWrite: false,
    sessionReadOnly: envCfg.mode === "strict_read_only",
    normalizedStatement: `${op} ${rawTarget}`,
  };
}

function deobfuscateShellToken(tok: string): string {
  let out = "";
  for (let i = 0; i < tok.length; i++) {
    const c = tok[i];
    if (c === "'" || c === '"') continue;
    if (c === "\\" && i + 1 < tok.length) {
      out += tok[++i];
      continue;
    }
    out += c;
  }
  return out;
}

function baseCmdVerb(tok: string): string {
  const clean = deobfuscateShellToken(tok);
  const slashParts = clean.split(/[/\\]/);
  return (slashParts[slashParts.length - 1] || clean).toLowerCase();
}

function splitShellSegments(cmd: string): string[][] {
  const segments: string[][] = [[]];
  let cur = "";
  let quote: "'" | '"' | null = null;
  const flush = () => {
    if (cur.length > 0) {
      segments[segments.length - 1].push(cur);
      cur = "";
    }
  };

  for (let i = 0; i < cmd.length; i++) {
    const c = cmd[i];
    if (quote) {
      cur += c;
      if (c === "\\" && quote === '"' && i + 1 < cmd.length) {
        cur += cmd[++i];
      } else if (c === quote) {
        quote = null;
      }
      continue;
    }
    if (c === "'" || c === '"') {
      quote = c;
      cur += c;
      continue;
    }
    if (c === "\\" && i + 1 < cmd.length) {
      cur += c + cmd[++i];
      continue;
    }
    if ((c === "$" || c === "<" || c === ">") && cmd[i + 1] === "(") {
      flush();
      segments.push([]);
      i++;
      continue;
    }
    if (c === ";" || c === "|" || c === "&" || c === "\n" || c === "\r" || c === "`" || c === ")") {
      flush();
      segments.push([]);
      continue;
    }
    if (/\s/.test(c)) {
      flush();
      continue;
    }
    cur += c;
  }
  flush();
  return segments.filter((s) => s.length > 0);
}

const PROD_SAFE_SHELL_CMDS = new Set([
  "ls",
  "pwd",
  "whoami",
  "id",
  "date",
  "uname",
  "uptime",
  "df",
  "du",
  "free",
  "ps",
  "stat",
  "wc",
  "head",
  "tail",
  "cat",
  "git",
]);
const PROD_SAFE_GIT_SUBS = new Set(["status", "log", "diff", "show", "branch", "rev-parse", "ls-files"]);

function hasCloudMetadataSsrf(lowerCmd: string): boolean {
  return (
    lowerCmd.includes("169.254.169.254") ||
    lowerCmd.includes("169.254.170.2") ||
    lowerCmd.includes("2852039166") ||
    lowerCmd.includes("0xa9fea9fe") ||
    lowerCmd.includes("0xa9.0xfe.0xa9.0xfe") ||
    lowerCmd.includes("0251.0376.0251.0376") ||
    lowerCmd.includes("fd00:ec2::254") ||
    lowerCmd.includes("metadata.google.internal") ||
    lowerCmd.includes("100.100.100.200")
  );
}

function hasSecretWildcardGlob(tok: string): boolean {
  if (!/[*?[\]]/.test(tok)) return false;
  const lower = tok.toLowerCase().replace(/\\/g, "/");
  return (
    lower.includes("/.s") ||
    lower.includes("/.a") ||
    lower.includes("/.g") ||
    lower.includes("/.k") ||
    lower.includes("/.n") ||
    lower.includes(".en") ||
    lower.includes("id_") ||
    lower.includes("/etc/sh") ||
    lower.includes("/etc/pa") ||
    lower.includes("/etc/su")
  );
}

function evaluateShell(req: EvaluationRequest, envCfg: EnvironmentPolicy, depth = 0): EvaluationDecision {
  if (depth > 4) {
    return deny(req, "SHELL_NESTED_SUBSHELL_LIMIT", "Excessive nested shell -c/eval depth (fail-closed)", envCfg);
  }
  if (req.statement.includes("\0")) {
    return deny(req, "SHELL_NULL_BYTE", "Null byte is forbidden in shell commands", envCfg);
  }
  const trimmed = req.statement.trim();
  if (!trimmed) return deny(req, "SHELL_EMPTY", "Empty shell command", envCfg);
  if (trimmed.includes(":(){")) return deny(req, "SHELL_FORK_BOMB", "Fork bomb pattern is forbidden", envCfg);

  const lowerFull = trimmed.toLowerCase();
  if (lowerFull.includes("/dev/tcp/") || lowerFull.includes("/dev/udp/")) {
    return deny(req, "SHELL_REVERSE_SHELL", "Network /dev/tcp or /dev/udp socket redirection is forbidden", envCfg);
  }
  if (hasCloudMetadataSsrf(lowerFull)) {
    return deny(req, "SHELL_CLOUD_METADATA_SSRF", "Accessing cloud instance metadata SSRF endpoints is forbidden", envCfg);
  }
  if (lowerFull.includes("aegis_kernel_bin")) {
    return deny(req, "SHELL_AEGIS_SELF_PROTECT", "Tampering with AEGIS_KERNEL_BIN is forbidden", envCfg);
  }

  const segments = splitShellSegments(trimmed);
  if (segments.length === 0) return deny(req, "SHELL_EMPTY", "Empty shell command", envCfg);

  for (const seg of segments) {
    for (const rawTok of seg) {
      const cleanTok = deobfuscateShellToken(rawTok);
      const strippedAt = cleanTok.replace(/^@/, "");
      const eqIdx = strippedAt.indexOf("=");
      const candidate = eqIdx !== -1 ? strippedAt.slice(eqIdx + 1) : strippedAt;
      if (isAegisSelfPath(candidate) || isAegisSelfPath(cleanTok)) {
        return deny(req, "SHELL_AEGIS_SELF_PROTECT", "Accessing or modifying AegisMCP policy/ledger via shell is forbidden", envCfg);
      }
      if (isProtectedSecretPath(candidate) || isProtectedSecretPath(cleanTok)) {
        return deny(req, "SHELL_SECRET_ACCESS", "Shell access to protected credentials, SSH keys, or .env secrets is forbidden", envCfg);
      }
      if (isGitHookOrConfigPath(candidate) || isGitHookOrConfigPath(cleanTok)) {
        return deny(req, "SHELL_GIT_HOOK_ACCESS", "Shell modification/access of .git/hooks or .git/config is forbidden", envCfg);
      }
      if (hasSecretWildcardGlob(candidate) || hasSecretWildcardGlob(rawTok)) {
        return deny(req, "SHELL_SECRET_GLOB_BLOCKED", "Wildcard globbing over hidden dotfiles or credential paths is forbidden", envCfg);
      }
    }
  }

  if (envCfg.mode === "strict_read_only") {
    if (/[;|&><`\r\n]/.test(trimmed) || trimmed.includes("$(")) {
      return deny(
        req,
        "SHELL_PROD_METACHAR_BLOCKED",
        "Shell chaining, pipes, subshells, and redirections are forbidden in strict_read_only mode",
        envCfg,
      );
    }
    const firstSeg = segments[0];
    const rawFirst = firstSeg[0];
    if (/['"\\]/.test(rawFirst)) {
      return deny(req, "SHELL_PROD_OBFUSCATED_CMD", "Quoted or escaped command verb is forbidden in strict_read_only mode", envCfg);
    }
    const verb = baseCmdVerb(rawFirst);
    if (!PROD_SAFE_SHELL_CMDS.has(verb)) {
      return deny(req, "SHELL_PROD_READ_ONLY", `Environment "${req.env}" is strict_read_only; command "${verb}" is forbidden`, envCfg);
    }
    if (verb === "git") {
      const sub = firstSeg[1] ? deobfuscateShellToken(firstSeg[1]).toLowerCase() : "";
      if (!PROD_SAFE_GIT_SUBS.has(sub)) {
        return deny(req, "SHELL_PROD_READ_ONLY", `git subcommand "${sub}" is forbidden in strict_read_only mode`, envCfg);
      }
    }
    return {
      decision: "ALLOW",
      ruleId: "SHELL_READ_ALLOW",
      reason: `Read-only shell "${verb}" allowed on env="${req.env}"`,
      env: req.env,
      protocol: "shell",
      isMutation: false,
      requireReadAfterWrite: false,
      sessionReadOnly: true,
      normalizedStatement: trimmed,
    };
  }

  let sawFetcher = false;
  let sawShellInterp = false;
  let sawEnvDump = false;
  let sawNetSink = false;
  const hasPipeOrSubst = trimmed.includes("|") || trimmed.includes("<(") || trimmed.includes("$(") || trimmed.includes("`");

  for (let segIdx = 0; segIdx < segments.length; segIdx++) {
    const seg = segments[segIdx];
    let verbIdx = 0;
    while (verbIdx < seg.length) {
      const t = deobfuscateShellToken(seg[verbIdx]);
      if (t.includes("=") && !t.startsWith("-") && !t.startsWith("/")) {
        verbIdx++;
        continue;
      }
      const w = baseCmdVerb(seg[verbIdx]);
      if (w === "env") {
        let probe = verbIdx + 1;
        while (probe < seg.length) {
          const pt = deobfuscateShellToken(seg[probe]);
          if (pt.startsWith("-") || (pt.includes("=") && !pt.startsWith("/"))) probe++;
          else break;
        }
        if (probe < seg.length) {
          verbIdx = probe;
          continue;
        }
        break;
      }
      if (["command", "builtin", "nohup", "time", "setsid", "stdbuf", "nice", "ionice", "xargs"].includes(w)) {
        verbIdx++;
        while (verbIdx < seg.length) {
          const ft = deobfuscateShellToken(seg[verbIdx]);
          if (ft === "--") {
            verbIdx++;
            break;
          }
          if (ft.startsWith("-")) {
            const takesVal =
              ["-n", "-c", "-I", "-L", "-P", "-s", "-d", "-a", "-E"].includes(ft) &&
              (w === "nice" || w === "ionice" || w === "xargs");
            verbIdx += takesVal && verbIdx + 1 < seg.length ? 2 : 1;
            continue;
          }
          break;
        }
        continue;
      }
      if (w === "timeout") {
        verbIdx++;
        while (verbIdx < seg.length) {
          const ft = deobfuscateShellToken(seg[verbIdx]);
          if (ft.startsWith("-")) {
            const takesVal = ft === "-k" || ft === "-s";
            verbIdx += takesVal && verbIdx + 1 < seg.length ? 2 : 1;
            continue;
          }
          break;
        }
        if (verbIdx < seg.length) verbIdx++; // skip timeout duration token
        continue;
      }
      break;
    }
    if (verbIdx >= seg.length) continue;

    const verb = baseCmdVerb(seg[verbIdx]);
    const args = seg.slice(verbIdx + 1).map(deobfuscateShellToken);
    const lowerArgs = args.map((a) => a.toLowerCase());

    if (["sh", "bash", "zsh", "dash", "ksh", "fish", "pwsh", "powershell"].includes(verb)) {
      const cPos = lowerArgs.findIndex(
        (a) => a === "-c" || a === "-command" || (a.startsWith("-") && a.endsWith("c") && !a.startsWith("--")),
      );
      if (cPos !== -1 && args[cPos + 1] !== undefined) {
        const subDec = evaluateShell({ ...req, statement: args[cPos + 1] }, envCfg, depth + 1);
        if (subDec.decision !== "ALLOW") return subDec;
      }
    }
    if (verb === "eval" && args.length > 0) {
      const subDec = evaluateShell({ ...req, statement: args.join(" ") }, envCfg, depth + 1);
      if (subDec.decision !== "ALLOW") return subDec;
    }
    const isScriptRuntime =
      verb.startsWith("python") || ["node", "nodejs", "deno", "bun", "perl", "ruby", "php"].includes(verb);
    if (isScriptRuntime && lowerArgs.some((a) => a === "-c" || a === "-e" || a === "-r" || a === "--eval")) {
      const joinedScript = lowerArgs.join(" ");
      for (const badInline of [
        ".ssh",
        ".aws",
        ".npmrc",
        ".env",
        "/etc/shadow",
        "/etc/passwd",
        "id_rsa",
        "id_ed25519",
        ".aegis-mcp",
        "aegis.yaml",
        ".git/hooks",
        "rm -rf /",
        "169.254.169.254",
      ]) {
        if (joinedScript.includes(badInline)) {
          return deny(req, "SHELL_INLINE_SCRIPT_DANGER", "Dangerous secret or destructive payload inside inline interpreter script", envCfg);
        }
      }
    }

    if (verb === "curl" || verb === "wget" || verb === "base64" || verb === "openssl" || verb === "xxd") sawFetcher = true;
    if (["sh", "bash", "zsh", "dash", "ksh", "fish", "pwsh", "powershell", "eval", "exec", "source"].includes(verb)) sawShellInterp = true;
    if (verb === "curl" || verb === "wget" || verb === "nc" || verb === "ncat" || verb === "netcat" || verb === "socat") sawNetSink = true;
    if (verb === "env" || verb === "printenv" || verb === "set" || verb === "export") sawEnvDump = true;

    if (hasPipeOrSubst && segIdx > 0) {
      const isShellInterp = ["sh", "bash", "zsh", "dash", "ksh", "fish", "pwsh", "powershell", "eval", "exec", "source"].includes(verb);
      const isScriptStdin =
        sawFetcher &&
        isScriptRuntime &&
        (lowerArgs.length === 0 || lowerArgs.some((a) => a === "-" || a === "-c" || a === "-e"));
      if (isShellInterp || isScriptStdin) {
        return deny(req, "SHELL_PIPE_TO_EXEC", `Piping input into interpreter "${verb}" is forbidden`, envCfg);
      }
    }

    if (["nc", "ncat", "netcat"].includes(verb) && lowerArgs.some((a) => a === "-e" || a === "-c" || a.startsWith("-e"))) {
      return deny(req, "SHELL_REVERSE_SHELL", "Netcat -e/-c command execution is forbidden", envCfg);
    }
    if (verb === "socat" && lowerArgs.some((a) => a.includes("exec:") || a.includes("system:"))) {
      return deny(req, "SHELL_REVERSE_SHELL", "socat EXEC/SYSTEM reverse shell is forbidden", envCfg);
    }
    if (
      ["bash", "sh", "zsh"].includes(verb) &&
      lowerArgs.some((a) => a === "-i" || a.startsWith("-i")) &&
      (trimmed.includes(">&") || trimmed.includes("0>&1"))
    ) {
      return deny(req, "SHELL_REVERSE_SHELL", "Interactive shell descriptor redirection reverse shell is forbidden", envCfg);
    }

    if (
      [
        "sudo",
        "su",
        "doas",
        "pkexec",
        "visudo",
        "chown",
        "chroot",
        "insmod",
        "modprobe",
        "mount",
        "umount",
        "launchctl",
        "systemctl",
      ].includes(verb)
    ) {
      return deny(req, "SHELL_PRIV_ESC", `Privileged or system command "${verb}" is forbidden`, envCfg);
    }
    if (
      verb === "chmod" &&
      lowerArgs.some((a) => a.includes("+s") || a === "4755" || a === "6755" || a === "777") &&
      lowerArgs.some((a) => a.includes("+s") || a === "4755" || a === "6755" || a === "/")
    ) {
      return deny(req, "SHELL_PRIV_ESC", "Privileged SUID or root chmod is forbidden", envCfg);
    }

    if (
      verb.startsWith("mkfs") ||
      ["fdisk", "parted", "wipefs", "shred", "shutdown", "reboot", "halt", "poweroff"].includes(verb)
    ) {
      return deny(req, "SHELL_DESTRUCTIVE_WIPE", `Destructive system command "${verb}" is forbidden`, envCfg);
    }
    if (verb === "dd" && lowerArgs.some((a) => a.startsWith("of=/dev/"))) {
      return deny(req, "SHELL_DESTRUCTIVE_WIPE", "Raw device write via dd of=/dev/* is forbidden", envCfg);
    }
    if (verb === "diskutil" && lowerArgs.some((a) => a.includes("erase"))) {
      return deny(req, "SHELL_DESTRUCTIVE_WIPE", "diskutil erase is forbidden", envCfg);
    }
    if (verb === "crontab" && lowerArgs.includes("-r")) {
      return deny(req, "SHELL_DESTRUCTIVE_WIPE", "crontab -r is forbidden", envCfg);
    }
    if (verb === "rm") {
      for (const a of lowerArgs) {
        if (a.startsWith("-")) continue;
        const t = a.replace(/\/+$/, "");
        if (
          t === "" ||
          a === "/*" ||
          t === "~" ||
          (a.startsWith("~/") && a.length <= 3) ||
          t === "$home" ||
          t === "${home}" ||
          t === ".." ||
          a.startsWith("../") ||
          t === "." ||
          t === "*"
        ) {
          return deny(req, "SHELL_DESTRUCTIVE_WIPE", `Destructive rm target "${a}" is forbidden`, envCfg);
        }
      }
    }

    if (
      verb === "git" &&
      lowerArgs[0] === "push" &&
      lowerArgs.some((a) => a === "-f" || a === "--force" || a.startsWith("--force-with-lease"))
    ) {
      return deny(req, "SHELL_GIT_FORCE_PUSH", "git push --force is forbidden by kernel guardrail", envCfg);
    }
    if (
      verb === "kubectl" &&
      lowerArgs[0] === "delete" &&
      lowerArgs.some((a) => ["namespace", "ns", "-a", "--all", "--all-namespaces"].includes(a))
    ) {
      return deny(req, "SHELL_INFRA_DESTROY", "Cluster-wide or namespace kubectl delete is forbidden", envCfg);
    }
    if (verb === "terraform" && lowerArgs.includes("destroy")) {
      return deny(req, "SHELL_INFRA_DESTROY", "terraform destroy is forbidden", envCfg);
    }
    if (verb === "aws" && lowerArgs.some((a, idx) => a === "s3" && lowerArgs[idx + 1] === "rb")) {
      return deny(req, "SHELL_INFRA_DESTROY", "aws s3 rb bucket deletion is forbidden", envCfg);
    }
    if (verb === "dropdb") {
      return deny(req, "SHELL_INFRA_DESTROY", "dropdb command is forbidden", envCfg);
    }
    if (verb === "redis-cli" && lowerArgs.some((a) => a === "flushall" || a === "flushdb")) {
      return deny(req, "SHELL_INFRA_DESTROY", "redis-cli FLUSHALL/FLUSHDB is forbidden", envCfg);
    }
  }

  if (sawFetcher && sawShellInterp && segments.length > 1) {
    return deny(
      req,
      "SHELL_PIPE_TO_EXEC",
      "Chaining network/decoder commands with a shell interpreter (download-and-exec) is forbidden",
      envCfg,
    );
  }
  if (sawEnvDump && sawNetSink) {
    return deny(req, "SHELL_ENV_EXFIL", "Exfiltrating environment variables over network commands is forbidden", envCfg);
  }

  const apvCheck = checkApprovalPatterns(trimmed, envCfg);
  if (apvCheck.invalidError) return deny(req, "POLICY_UNSAFE_REGEX", apvCheck.invalidError, envCfg);
  if (apvCheck.matched) {
    return {
      decision: "REQUIRE_APPROVAL",
      ruleId: "SHELL_APPROVAL_REQUIRED",
      reason: `Shell command matched approval pattern /${apvCheck.matched}/i; human approval required`,
      env: req.env,
      protocol: "shell",
      isMutation: true,
      requireReadAfterWrite: false,
      sessionReadOnly: false,
      normalizedStatement: trimmed,
    };
  }

  return {
    decision: "ALLOW",
    ruleId: "SHELL_TEST_ALLOW",
    reason: `Guarded shell command allowed on env="${req.env}"`,
    env: req.env,
    protocol: "shell",
    isMutation: true,
    requireReadAfterWrite: false,
    sessionReadOnly: false,
    normalizedStatement: trimmed,
  };
}

/**
 * Deterministic Policy Kernel Entrypoint.
 * Fail-closed: unknown env, RBAC violation, or unknown protocol always yields DENY.
 */
export function evaluateStatement(
  req: EvaluationRequest,
  policy: FirewallPolicy,
  opts: { rateLimiter?: MutationRateLimiter; enforceRateLimit?: boolean } = {},
): EvaluationDecision {
  const envKey = String(req.env || "").trim().toLowerCase();
  if (!envKey) {
    return deny(req, "ENV_REQUIRED", 'Missing required "env" parameter (fail-closed)');
  }
  const envCfg = policy.environments[envKey];
  if (!envCfg) {
    return deny(req, "ENV_UNKNOWN", `Unknown environment "${envKey}" in policy "${policy.policyName}" (fail-closed)`);
  }

  // Optional RBAC role enforcement
  if (req.role) {
    const roleCfg = policy.roles?.[req.role];
    if (!roleCfg) {
      return deny(req, "RBAC_UNKNOWN_ROLE", `Unknown RBAC role "${req.role}" (fail-closed)`, envCfg);
    }
    const allowedEnvs = (roleCfg.allowedEnvs ?? []).map((e) => e.trim().toLowerCase());
    if (!allowedEnvs.includes(envKey) && !allowedEnvs.includes("*")) {
      return deny(req, "RBAC_ENV_FORBIDDEN", `Role "${req.role}" is not permitted to access env="${envKey}"`, envCfg);
    }
  }

  const normalizedReq: EvaluationRequest = { ...req, env: envKey };
  let decision: EvaluationDecision;
  switch (req.protocol) {
    case "sql":
      decision = evaluateSql(normalizedReq, envCfg);
      break;
    case "mongo":
      decision = evaluateMongo(normalizedReq, envCfg);
      break;
    case "redis":
      decision = evaluateRedis(normalizedReq, envCfg);
      break;
    case "fs":
      decision = evaluateFs(normalizedReq, envCfg);
      break;
    case "shell":
      decision = evaluateShell(normalizedReq, envCfg);
      break;
    default:
      return deny(normalizedReq, "PROTOCOL_UNKNOWN", `Unsupported protocol "${String(req.protocol)}"`, envCfg);
  }

  // RBAC mutation prohibition check
  if (req.role && decision.isMutation && policy.roles?.[req.role]?.allowMutations === false) {
    return deny(normalizedReq, "RBAC_MUTATION_FORBIDDEN", `Role "${req.role}" is read-only and cannot execute mutations`, envCfg);
  }

  // Sliding-window mutation rate limit circuit breaker -> escalates to REQUIRE_APPROVAL
  if (
    opts.enforceRateLimit !== false &&
    decision.decision === "ALLOW" &&
    decision.isMutation &&
    envCfg.maxMutationsPerMinute &&
    envCfg.maxMutationsPerMinute > 0
  ) {
    const limiter = opts.rateLimiter ?? defaultMutationLimiter;
    const rlKey = `${req.actor || "default"}|${envKey}`;
    const rl = limiter.checkAndRecord(rlKey, envCfg.maxMutationsPerMinute);
    if (!rl.allowed) {
      return {
        ...decision,
        decision: "REQUIRE_APPROVAL",
        ruleId: "MUTATION_RATE_LIMIT_EXCEEDED",
        reason: `Mutation rate limit exceeded (${rl.countInWindow}/${envCfg.maxMutationsPerMinute} per 60s on env="${envKey}"); human approval required`,
      };
    }
  }

  return decision;
}
