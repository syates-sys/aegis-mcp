import { compileSafePolicyRegex } from "../policy/safe-regex.js";
import type { EnvironmentPolicy, EvaluationDecision, EvaluationRequest, FirewallPolicy } from "../policy/types.js";
import { defaultMutationLimiter, type MutationRateLimiter } from "./rate-limiter.js";

const SQL_READ_LEADS = new Set(["SELECT", "SHOW", "DESC", "DESCRIBE", "EXPLAIN", "WITH"]);
const SQL_MUTATION_LEADS = new Set(["INSERT", "UPDATE", "DELETE", "REPLACE"]);
const SQL_FORBIDDEN_ADMIN_RE =
  /\b(?:DROP|TRUNCATE|ALTER|CREATE|GRANT|REVOKE|CALL|EXECUTE|PREPARE|DEALLOCATE|FLUSH|RESET|PURGE|KILL|LOCK|UNLOCK|RENAME|HANDLER|LOAD|SHUTDOWN|COPY|DO)\b/i;
const SQL_FORBIDDEN_DML_RE =
  /\b(?:INSERT|UPDATE|DELETE|REPLACE|DROP|TRUNCATE|ALTER|CREATE|GRANT|REVOKE|SET|CALL|EXECUTE|PREPARE|DEALLOCATE|FLUSH|RESET|PURGE|KILL|LOCK|UNLOCK|RENAME|HANDLER|LOAD|SHUTDOWN|COPY|DO)\b/i;
const SQL_BAD_PATTERNS: Array<[RegExp, string, string]> = [
  [/\bINTO\s*(?:OUTFILE|DUMPFILE|@)/i, "SQL_FILE_OR_VAR_OUT", "INTO OUTFILE/DUMPFILE/@ is forbidden"],
  [/:=/, "SQL_SESSION_VAR", "Session variable assignment (:=) is forbidden"],
  [/\bFOR\s+(?:UPDATE|SHARE)\b/i, "SQL_LOCK_CLAUSE", "FOR UPDATE/SHARE lock clause is forbidden in read-only mode"],
  [/\bLOCK\s+IN\s+SHARE\s+MODE\b/i, "SQL_LOCK_SHARE", "LOCK IN SHARE MODE is forbidden"],
  [
    /\b(?:GET_LOCK|RELEASE_LOCK|RELEASE_ALL_LOCKS|LOAD_FILE|SLEEP|BENCHMARK|PG_READ_FILE|PG_READ_BINARY_FILE|PG_LS_DIR|PG_STAT_FILE|PG_EXECUTE_SERVER_PROGRAM|LO_IMPORT|LO_EXPORT|PG_TERMINATE_BACKEND|PG_CANCEL_BACKEND|SET_CONFIG|DBLINK|DBLINK_EXEC)\s*\(/i,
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
]);

const REDIS_WRITE_CMDS = new Set([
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

  return { tables: [], multiTableAmbiguous: false };
}

function matchDollarQuote(s: string, start: number): { matched: false } | { matched: true; end: number | null } {
  if (s[start] !== "$") return { matched: false };
  const rest = s.slice(start);
  const m = rest.match(/^\$(?:[A-Za-z_][A-Za-z0-9_]*)?\$/);
  if (!m) return { matched: false };
  const tag = m[0];
  const closeIdx = s.indexOf(tag, start + tag.length);
  return { matched: true, end: closeIdx === -1 ? null : closeIdx + tag.length };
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

function isColOrParamWhereToken(tok: string): boolean {
  if (tok === "?" || tok.startsWith("$") || tok === "_TUPLE_COL_") return true;
  if (tok === "_SUBQ_" || tok === "_LIST_") return false;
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
          out.push(hasCol ? `_FN_${fnName}_${inner.join("_")}_` : "''");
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
    const joined = atom.join(" ");
    if (
      joined === "FALSE" ||
      joined === "0" ||
      joined === "1 = 0" ||
      joined === "'' != ''" ||
      joined === "'' <> ''" ||
      joined === "NOT TRUE" ||
      joined === "NOT 1"
    ) {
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
        keywordSafe += " '' ";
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
        stripped += " '' ";
        keywordSafe += " '' ";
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

  if (isReadOnlyEnv && !isReadLead) {
    return deny(
      req,
      "SQL_PROD_READ_ONLY",
      `Environment "${req.env}" is strict_read_only; "${lead || "?"}" statement is forbidden`,
      envCfg,
    );
  }
  if (!isReadLead && !isMutationLead) {
    return deny(req, "SQL_FORBIDDEN_LEAD", `SQL statement "${lead || "?"}" is forbidden (DDL/admin blocked)`, envCfg);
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
  if (envCfg.blockDdl !== false && SQL_FORBIDDEN_ADMIN_RE.test(keywordSafe)) {
    return deny(req, "SQL_DDL_BLOCKED", "DDL or admin SQL keyword is forbidden even in guarded_crud mode", envCfg);
  }
  if (
    /\b(?:mysql|information_schema|performance_schema|sys)\s*\./i.test(unbackticked) ||
    (req.db && /^(?:mysql|information_schema|performance_schema|sys)$/i.test(req.db.trim()))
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
  const isWrite = MONGO_WRITE_METHODS.has(method);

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
  if (args.length < 2) {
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
