import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import type { EvaluationDecision } from "../policy/types.js";
import { redactTextSecrets } from "../security/redactor.js";
import { withFileLock } from "./file-lock.js";

export interface AuditEntry {
  seq: number;
  ts: string;
  actor: string;
  env: string;
  protocol: string;
  statement: string;
  decision: string;
  ruleId: string;
  reason: string;
  isMutation: boolean;
  requireReadAfterWrite: boolean;
  durationMs: number;
  prevHash: string;
  entryHash: string;
}

const GENESIS_HASH = "0".repeat(64);

function computeEntryHash(payload: Omit<AuditEntry, "entryHash">): string {
  return crypto.createHash("sha256").update(JSON.stringify(payload)).digest("hex");
}

/**
 * Append-only, hash-chained JSONL audit ledger.
 * Any post-hoc tampering or deletion of an entry breaks the SHA-256 chain.
 */
export class AuditLedger {
  constructor(private readonly filePath: string) {}

  private readAllRaw(): { entries: AuditEntry[]; parseError?: { lineNo: number; message: string } } {
    if (!fs.existsSync(this.filePath)) return { entries: [] };
    const lines = fs
      .readFileSync(this.filePath, "utf8")
      .split("\n")
      .map((l) => l.trim())
      .filter(Boolean);
    const entries: AuditEntry[] = [];
    for (let i = 0; i < lines.length; i++) {
      try {
        entries.push(JSON.parse(lines[i]) as AuditEntry);
      } catch (err) {
        return {
          entries,
          parseError: { lineNo: i + 1, message: err instanceof Error ? err.message : String(err) },
        };
      }
    }
    return { entries };
  }

  append(input: {
    actor?: string;
    statement: string;
    result: EvaluationDecision;
    durationMs: number;
  }): AuditEntry {
    fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
    return withFileLock(this.filePath, () => {
      const { entries: existing } = this.readAllRaw();
      const last = existing[existing.length - 1];
      const base: Omit<AuditEntry, "entryHash"> = {
        seq: last ? last.seq + 1 : 1,
        ts: new Date().toISOString(),
        actor: input.actor || "ai-agent",
        env: input.result.env,
        protocol: input.result.protocol,
        statement: redactTextSecrets(input.statement),
        decision: input.result.decision,
        ruleId: input.result.ruleId,
        reason: input.result.reason,
        isMutation: input.result.isMutation,
        requireReadAfterWrite: input.result.requireReadAfterWrite,
        durationMs: input.durationMs,
        prevHash: last ? last.entryHash : GENESIS_HASH,
      };
      const entry: AuditEntry = { ...base, entryHash: computeEntryHash(base) };
      fs.appendFileSync(this.filePath, `${JSON.stringify(entry)}\n`, "utf8");
      return entry;
    });
  }

  tail(limit = 20): AuditEntry[] {
    const { entries } = this.readAllRaw();
    return entries.slice(-Math.max(1, limit));
  }

  verifyIntegrity(): { ok: boolean; count: number; brokenAtSeq?: number; error?: string } {
    const { entries: all, parseError } = this.readAllRaw();
    if (parseError) {
      return {
        ok: false,
        count: all.length,
        brokenAtSeq: parseError.lineNo,
        error: `corrupted JSONL at line ${parseError.lineNo}: ${parseError.message}`,
      };
    }
    let expectedPrev = GENESIS_HASH;
    for (const entry of all) {
      if (entry.prevHash !== expectedPrev) {
        return { ok: false, count: all.length, brokenAtSeq: entry.seq, error: "prevHash mismatch (chain broken)" };
      }
      const { entryHash, ...rest } = entry;
      const recomputed = computeEntryHash(rest);
      if (recomputed !== entryHash) {
        return { ok: false, count: all.length, brokenAtSeq: entry.seq, error: "entryHash mismatch (entry tampered)" };
      }
      expectedPrev = entryHash;
    }
    return { ok: true, count: all.length };
  }
}
