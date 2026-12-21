export type FirewallProtocol = "sql" | "mongo" | "redis";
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
  blockDdl?: boolean;
  requireReadAfterWrite?: boolean;
  requireNonEmptyFilterOnMongoMany?: boolean;
  blockMongoDrop?: boolean;
  blockedRedisCommands?: string[];
  requireApprovalPatterns?: string[];
}

export interface FirewallPolicy {
  version: string;
  policyName: string;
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
