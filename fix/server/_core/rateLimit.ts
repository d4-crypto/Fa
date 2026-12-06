/**
 * Sliding-window rate limiter kept in process memory.
 *
 * It protects the login endpoint against password guessing and caps write
 * throughput per account. Multi-instance deployments should move the counters
 * to a shared store; the interface below is the seam for that.
 */

export interface RateLimitDecision {
  allowed: boolean;
  remaining: number;
  /** Milliseconds the caller must wait before retrying. */
  retryAfterMs: number;
  limit: number;
}

export class RateLimiter {
  private readonly hits = new Map<string, number[]>();

  constructor(
    private readonly limit: number,
    private readonly windowMs: number,
    private readonly maxKeys = 20000
  ) {}

  check(key: string, now = Date.now()): RateLimitDecision {
    const cutoff = now - this.windowMs;
    const timestamps = (this.hits.get(key) ?? []).filter(t => t > cutoff);

    if (timestamps.length >= this.limit) {
      const oldest = timestamps[0] ?? now;
      this.hits.set(key, timestamps);
      return {
        allowed: false,
        remaining: 0,
        retryAfterMs: Math.max(0, oldest + this.windowMs - now),
        limit: this.limit,
      };
    }

    timestamps.push(now);
    this.hits.set(key, timestamps);

    if (this.hits.size > this.maxKeys) this.prune(now);

    return {
      allowed: true,
      remaining: this.limit - timestamps.length,
      retryAfterMs: 0,
      limit: this.limit,
    };
  }

  /** Clears the counter, e.g. after a successful login. */
  reset(key: string): void {
    this.hits.delete(key);
  }

  /** Drops counters that fell out of their window. */
  prune(now = Date.now()): void {
    const cutoff = now - this.windowMs;
    for (const [key, timestamps] of this.hits) {
      const kept = timestamps.filter(t => t > cutoff);
      if (kept.length === 0) this.hits.delete(key);
      else this.hits.set(key, kept);
    }
  }

  get size(): number {
    return this.hits.size;
  }
}
