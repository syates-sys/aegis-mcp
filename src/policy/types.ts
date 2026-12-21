export type FirewallProtocol = "sql" | "mongo" | "redis" | "fs" | "shell";
export type PolicyMode = "strict_read_only" | "guarded_crud";
export type DecisionKind = "ALLOW" | "DENY" | "REQUIRE_APPROVAL";

export interface RolePolicy {
  allowedEnvs: string[];
  allowMutations?: boolean;
}

export interface EnvironmentPolicy {
  mode: PolicyMode;
  sessionReadOnly?: boolean;
  maxScanRows?: number;
  redactFields?: string[];
  blockedTables?: string[];
  /** Optional strict allowlist of SQL tables permitted for INSERT/UPDATE/DELETE/REPLACE in guarded_crud mode. */
  allowedWriteTables?: string[];
  /** Optional strict allowlist of MongoDB collections permitted for write methods in guarded_crud mode. */
  allowedWriteCollections?: string[];
  /** Optional sliding-window cap on mutations per 60s before circuit-breaking into REQUIRE_APPROVAL. */
  maxMutationsPerMinute?: number;
  requireWhereOnSqlMutation?: boolean;
  /** Block tautological WHERE clauses on UPDATE/DELETE such as `WHERE 1=1`, `WHERE true`, or `OR 1=1` (default true). */
  blockTautologyWhere?: boolean;
  blockDdl?: boolean;
  requireReadAfterWrite?: boolean;
  requireNonEmptyFilterOnMongoMany?: boolean;
  blockMongoDrop?: boolean;
  blockedRedisCommands?: string[];
  /** Optional blocked filesystem path substrings/prefixes for `fs` protocol. */
  blockedPaths?: string[];
  /** Optional strict allowlist of writable directory prefixes for `fs` protocol in guarded_crud mode. */
  allowedWritePaths?: string[];
  /** Scrub or block MCP tool-poisoning & indirect prompt-injection payloads in downstream responses (default true). */
  guardPromptInjection?: boolean;
  requireApprovalPatterns?: string[];
}

export type UnknownToolPolicy = "passthrough" | "allow_readonly" | "deny";

export interface FirewallPolicy {
  version: string;
  policyName: string;
  /** Optional fallback environment when wrapping community MCP servers whose tool arguments omit `env` (e.g. 'prod'). */
  defaultEnv?: string;
  /** Optional fallback protocol when wrapping single-engine MCP servers ('sql' | 'mongo' | 'redis'). */
  defaultProtocol?: FirewallProtocol;
  /** Policy for tools/call invocations that carry no recognizable statement (default 'allow_readonly'; 'deny' for strict fail-closed). */
  unknownToolPolicy?: UnknownToolPolicy;
  /** Tool names explicitly allowed to pass through without a statement even when unknownToolPolicy is 'deny' (e.g. ['list_tables', 'describe_table']). */
  passthroughTools?: string[];
  /** Custom argument field names to inspect as raw statements in addition to query/sql/statement/cmd. */
  statementFields?: string[];
  environments: Record<string, EnvironmentPolicy>;
  /** Optional RBAC role definitions keyed by role name. */
  roles?: Record<string, RolePolicy>;
}

export interface EvaluationRequest {
  env: string;
  protocol: FirewallProtocol;
  statement: string;
  db?: string;
  actor?: string;
  role?: string;
}

export interface EvaluationDecision {
  decision: DecisionKind;
  ruleId: string;
  reason: string;
  env: string;
  protocol: FirewallProtocol;
  isMutation: boolean;
  requireReadAfterWrite: boolean;
  sessionReadOnly: boolean;
  normalizedStatement?: string;
  metadata?: Record<string, unknown>;
}
