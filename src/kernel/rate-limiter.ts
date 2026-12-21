/**
 * Sliding-window (60s) mutation circuit-breaker per (actor, env).
 * Protects test databases against runaway AI agent loops executing hundreds of writes per minute.
 */
export class MutationRateLimiter {
  private readonly windows = new Map<string, number[]>();

  checkAndRecord(key: string, maxPerMinute: number, nowMs = Date.now()): { allowed: boolean; countInWindow: number } {
    if (!Number.isFinite(maxPerMinute) || maxPerMinute <= 0) {
      return { allowed: true, countInWindow: 0 };
    }
    const cutoff = nowMs - 60_000;
    const prev = this.windows.get(key) ?? [];
    const active = prev.filter((ts) => ts > cutoff);
    if (active.length >= maxPerMinute) {
      this.windows.set(key, active);
      return { allowed: false, countInWindow: active.length };
    }
    active.push(nowMs);
    this.windows.set(key, active);
    if (this.windows.size > 1024) {
      const oldestKey = this.windows.keys().next().value;
      if (oldestKey !== undefined) this.windows.delete(oldestKey);
    }
    return { allowed: true, countInWindow: active.length };
  }

  reset(): void {
    this.windows.clear();
  }
}

export const defaultMutationLimiter = new MutationRateLimiter();
