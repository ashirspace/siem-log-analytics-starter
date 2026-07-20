import type { NextFunction, Request, RequestHandler, Response } from 'express';

interface Bucket {
  count: number;
  resetAt: number;
}

export interface RateLimiterOptions {
  windowMs: number;
  max: number;
}

/**
 * A minimal in-memory fixed-window limiter, keyed by client IP — no new dependency, consistent
 * with this project's zero-cost-by-default approach. This is deliberately separate from the
 * per-account lockout already in apps/api/src/auth/routes.ts: that stops one account being
 * brute-forced; this stops one source hammering the endpoint across many different accounts, or
 * simply flooding it with requests. Only suitable for a single API process — a multi-instance
 * deployment would need a shared store (e.g. Redis) instead, noted here rather than built
 * speculatively since the `lite`/default profile only ever runs one API process.
 */
export function createRateLimiter(options: RateLimiterOptions): RequestHandler {
  const buckets = new Map<string, Bucket>();

  const pruneExpired = () => {
    const now = Date.now();
    for (const [key, bucket] of buckets) {
      if (bucket.resetAt <= now) buckets.delete(key);
    }
  };
  const pruneInterval = setInterval(pruneExpired, options.windowMs).unref();

  const middleware = (req: Request, res: Response, next: NextFunction) => {
    const key = req.ip ?? 'unknown';
    const now = Date.now();
    let bucket = buckets.get(key);
    if (!bucket || bucket.resetAt <= now) {
      bucket = { count: 0, resetAt: now + options.windowMs };
      buckets.set(key, bucket);
    }
    bucket.count += 1;

    if (bucket.count > options.max) {
      const retryAfterSeconds = Math.ceil((bucket.resetAt - now) / 1000);
      res.setHeader('Retry-After', String(retryAfterSeconds));
      return res.status(429).json({ error: 'Too many requests, try again later' });
    }
    next();
  };

  // Exposed only so tests can stop the prune timer instead of leaking an open handle.
  (middleware as RequestHandler & { stop?: () => void }).stop = () => clearInterval(pruneInterval);
  return middleware;
}
