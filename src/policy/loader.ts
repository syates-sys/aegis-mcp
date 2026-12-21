import fs from "node:fs";
import path from "node:path";
import { compileSafePolicyRegex } from "./safe-regex.js";
import type { FirewallPolicy } from "./types.js";
import { parsePolicyYaml } from "./yaml.js";

export const DEFAULT_POLICY: FirewallPolicy = {
  version: "1.0",
  policyName: "builtin-zero-trust-policy",
  environments: {
    prod: {
      mode: "strict_read_only",
      sessionReadOnly: true,
      maxScanRows: 10_000_000,
      redactFields: ["password", "passwd", "token", "secret", "api_key", "phone", "mobile", "ssn", "credit_card"],
      blockedTables: ["mysql.user", "mysql.global_priv", "mysql.db"],
      requireApprovalPatterns: [],
    },
    test: {
      mode: "guarded_crud",
      sessionReadOnly: false,
      maxScanRows: 50_000_000,
      redactFields: ["password", "passwd", "secret", "api_key"],
      requireWhereOnSqlMutation: true,
      blockDdl: true,
      requireReadAfterWrite: true,
      requireNonEmptyFilterOnMongoMany: true,
      blockMongoDrop: true,
      blockedRedisCommands: [
        "KEYS",
        "FLUSHDB",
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
      ],
      requireApprovalPatterns: ["DELETE\\s+FROM\\s+billing_orders", "deleteMany"],
    },
    dev: {
      mode: "guarded_crud",
      sessionReadOnly: false,
      maxScanRows: 50_000_000,
      redactFields: ["password", "passwd", "secret", "api_key", "token"],
      requireWhereOnSqlMutation: true,
      blockTautologyWhere: true,
      blockDdl: false,
      requireReadAfterWrite: false,
      requireNonEmptyFilterOnMongoMany: true,
      blockMongoDrop: true,
      blockedRedisCommands: [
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
      ],
      requireApprovalPatterns: [],
    },
  },
};

export function resolvePolicyPath(policyPath?: string): string | null {
  const explicit = policyPath || process.env.AEGIS_POLICY_PATH;
  if (explicit) return path.resolve(explicit);

  for (const name of ["aegis.yaml", "aegis.yml", "policy.yaml", "policy.example.yaml", "policy.example.json"]) {
    const candidate = path.resolve(process.cwd(), name);
    if (fs.existsSync(candidate)) return candidate;
  }
  return null;
}

export function parsePolicyFile(filePath: string): FirewallPolicy {
  const raw = fs.readFileSync(filePath, "utf8");
  const lower = filePath.toLowerCase();
  const parsed = (lower.endsWith(".yaml") || lower.endsWith(".yml") ? parsePolicyYaml(raw) : JSON.parse(raw)) as FirewallPolicy;
  if (!parsed || typeof parsed !== "object" || !parsed.environments || typeof parsed.environments !== "object") {
    throw new Error(`Invalid policy file "${filePath}": missing environments map`);
  }
  const envKeys = Object.keys(parsed.environments);
  if (envKeys.length === 0) {
    throw new Error(`Invalid policy file "${filePath}": environments map is empty`);
  }
  for (const [envName, envCfg] of Object.entries(parsed.environments)) {
    if (!envCfg || (envCfg.mode !== "strict_read_only" && envCfg.mode !== "guarded_crud")) {
      throw new Error(`Invalid policy mode for env "${envName}": ${String(envCfg?.mode)}`);
    }
    for (const pat of envCfg.requireApprovalPatterns ?? []) {
      compileSafePolicyRegex(pat, "i");
    }
  }
  return parsed;
}

export function loadPolicy(policyPath?: string): FirewallPolicy {
  const resolved = resolvePolicyPath(policyPath);
  if (!resolved) return DEFAULT_POLICY;
  return parsePolicyFile(resolved);
}

/**
 * Hot-reloading, fail-safe policy store.
 * Checks mtime on access; if a reload fails due to invalid YAML/JSON syntax,
 * keeps the last known good policy and emits a stderr warning instead of crashing or opening gates.
 */
export class PolicyStore {
  private readonly filePath: string | null;
  private current: FirewallPolicy;
  private lastMtimeMs = 0;
  private lastSize = -1;

  constructor(policyPath?: string) {
    this.filePath = resolvePolicyPath(policyPath);
    if (this.filePath) {
      const stat = fs.statSync(this.filePath);
      this.current = parsePolicyFile(this.filePath);
      this.lastMtimeMs = stat.mtimeMs;
      this.lastSize = stat.size;
    } else {
      this.current = DEFAULT_POLICY;
    }
  }

  get(): FirewallPolicy {
    if (!this.filePath) return this.current;
    try {
      const stat = fs.statSync(this.filePath);
      if (stat.mtimeMs !== this.lastMtimeMs || stat.size !== this.lastSize) {
        const reloaded = parsePolicyFile(this.filePath);
        this.current = reloaded;
        this.lastMtimeMs = stat.mtimeMs;
        this.lastSize = stat.size;
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      process.stderr.write(`[aegis-policy] Hot-reload failed for "${this.filePath}"; keeping last known good policy: ${msg}\n`);
    }
    return this.current;
  }
}
