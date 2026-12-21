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
const TAIL_CHUNK_BYTES = 64 * 1024;

function computeEntryHash(payload: Omit<AuditEntry, "entryHash">): string {
  return crypto.createHash("sha256").update(JSON.stringify(payload)).digest("hex");
}

/**
 * Append-only, hash-chained JSONL audit ledger with O(1) tail-seek append & tail reads.
 * Any post-hoc tampering or deletion of an entry breaks the SHA-256 chain.
 */
export class AuditLedger {
  private cachedHead: { size: number; mtimeMs: number; seq: number; entryHash: string } | null = null;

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

  /**
   * Constant-time O(1) lookup of the latest (seq, entryHash) by reading only the tail chunk
   * of `audit.jsonl` (or 0 disk reads when in-memory stat cursor matches).
   */
  private readLastCursorLocked(): { seq: number; entryHash: string } {
    if (!fs.existsSync(this.filePath)) {
      this.cachedHead = null;
      return { seq: 0, entryHash: GENESIS_HASH };
    }
    const stat = fs.statSync(this.filePath);
    if (stat.size === 0) {
      this.cachedHead = null;
      return { seq: 0, entryHash: GENESIS_HASH };
    }
    if (this.cachedHead && this.cachedHead.size === stat.size && this.cachedHead.mtimeMs === stat.mtimeMs) {
      return { seq: this.cachedHead.seq, entryHash: this.cachedHead.entryHash };
    }

    const fd = fs.openSync(this.filePath, "r");
    try {
      let windowSize = Math.min(stat.size, TAIL_CHUNK_BYTES);
      while (true) {
        const offset = stat.size - windowSize;
        const buf = Buffer.allocUnsafe(windowSize);
        const bytesRead = fs.readSync(fd, buf, 0, windowSize, offset);
        const chunk = buf.subarray(0, bytesRead).toString("utf8");
        const lines = chunk
          .split("\n")
          .map((l) => l.trim())
          .filter(Boolean);
        // If offset > 0 and there's only 1 line, that single line might have been sliced mid-UTF8/JSON
        if (lines.length >= 2 || offset === 0) {
          const lastLine = lines[lines.length - 1];
          if (!lastLine) return { seq: 0, entryHash: GENESIS_HASH };
          const parsed = JSON.parse(lastLine) as AuditEntry;
          this.cachedHead = { size: stat.size, mtimeMs: stat.mtimeMs, seq: parsed.seq, entryHash: parsed.entryHash };
          return { seq: parsed.seq, entryHash: parsed.entryHash };
        }
        if (windowSize >= stat.size) break;
        windowSize = Math.min(stat.size, windowSize * 4);
      }
    } catch {
      // Fallback to full scan if tail line was malformed
      const { entries } = this.readAllRaw();
      const last = entries[entries.length - 1];
      return last ? { seq: last.seq, entryHash: last.entryHash } : { seq: 0, entryHash: GENESIS_HASH };
    } finally {
      fs.closeSync(fd);
    }
    return { seq: 0, entryHash: GENESIS_HASH };
  }

  append(input: {
    actor?: string;
    statement: string;
    result: EvaluationDecision;
    durationMs: number;
  }): AuditEntry {
    fs.mkdirSync(path.dirname(this.filePath), { recursive: true, mode: 0o700 });
    return withFileLock(this.filePath, () => {
      const last = this.readLastCursorLocked();
      const base: Omit<AuditEntry, "entryHash"> = {
        seq: last.seq + 1,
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
        prevHash: last.entryHash,
      };
      const entry: AuditEntry = { ...base, entryHash: computeEntryHash(base) };
      const existed = fs.existsSync(this.filePath);
      fs.appendFileSync(this.filePath, `${JSON.stringify(entry)}\n`, { encoding: "utf8", mode: 0o600 });
      if (!existed && process.platform !== "win32") {
        try {
          fs.chmodSync(this.filePath, 0o600);
        } catch {
          // ignore
        }
      }
      try {
        const st = fs.statSync(this.filePath);
        this.cachedHead = { size: st.size, mtimeMs: st.mtimeMs, seq: entry.seq, entryHash: entry.entryHash };
      } catch {
        this.cachedHead = null;
      }
      return entry;
    });
  }

  /**
   * Constant-time O(1) tail reader via backward window expansion (never reads full multi-MB ledger for UI polls).
   */
  tail(limit = 20): AuditEntry[] {
    const want = Math.max(1, limit);
    if (!fs.existsSync(this.filePath)) return [];
    const stat = fs.statSync(this.filePath);
    if (stat.size === 0) return [];

    const fd = fs.openSync(this.filePath, "r");
    try {
      let windowSize = Math.min(stat.size, Math.max(16 * 1024, want * 1024));
      while (true) {
        const offset = stat.size - windowSize;
        const buf = Buffer.allocUnsafe(windowSize);
        const bytesRead = fs.readSync(fd, buf, 0, windowSize, offset);
        const rawLines = buf.subarray(0, bytesRead).toString("utf8").split("\n");
        // Drop potentially partial leading line when offset > 0
        const completeLines = (offset > 0 ? rawLines.slice(1) : rawLines).map((l) => l.trim()).filter(Boolean);
        if (completeLines.length >= want || offset === 0) {
          const slice = completeLines.slice(-want);
          const out: AuditEntry[] = [];
          for (const l of slice) {
            try {
              out.push(JSON.parse(l) as AuditEntry);
            } catch {
              // skip corrupted line in tail preview; verifyIntegrity() catches corruption strictly
            }
          }
          return out;
        }
        windowSize = Math.min(stat.size, windowSize * 4);
      }
    } finally {
      fs.closeSync(fd);
    }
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
