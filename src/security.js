import { timingSafeEqual } from "node:crypto";

export const DEFAULT_SECURITY_HEADERS = Object.freeze({
  "Content-Security-Policy":
    "default-src 'self'; base-uri 'self'; frame-ancestors 'none'; object-src 'none'",
  "Cross-Origin-Opener-Policy": "same-origin",
  "Cross-Origin-Resource-Policy": "same-origin",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
});

export function applySecurityHeaders(headers, overrides = {}) {
  const result = new Map(
    Object.entries({ ...DEFAULT_SECURITY_HEADERS, ...overrides })
      .filter(([name, value]) => name && typeof value === "string")
      .map(([name, value]) => [name, value]),
  );

  for (const [name, value] of result) {
    headers.set(name, value);
  }

  return result;
}

export function constantTimeEquals(actual, expected) {
  if (typeof actual !== "string" || typeof expected !== "string") {
    return false;
  }

  const actualBuffer = Buffer.from(actual);
  const expectedBuffer = Buffer.from(expected);
  if (actualBuffer.length !== expectedBuffer.length) {
    return false;
  }

  return timingSafeEqual(actualBuffer, expectedBuffer);
}

export class RateLimiter {
  constructor({ limit = 100, windowMs = 60_000, now = Date.now } = {}) {
    if (!Number.isInteger(limit) || limit < 1) {
      throw new RangeError("limit must be a positive integer");
    }
    if (!Number.isFinite(windowMs) || windowMs < 1) {
      throw new RangeError("windowMs must be positive");
    }

    this.limit = limit;
    this.windowMs = windowMs;
    this.now = now;
    this.windows = new Map();
  }

  consume(key) {
    if (typeof key !== "string" || key.length === 0) {
      throw new TypeError("key must be a non-empty string");
    }

    const currentTime = this.now();
    const resetTime = currentTime + this.windowMs;
    let entry = this.windows.get(key);

    if (!entry || entry.resetTime <= currentTime) {
      entry = { count: 0, resetTime };
      this.windows.set(key, entry);
    }

    entry.count += 1;
    const remaining = Math.max(0, this.limit - entry.count);
    const allowed = entry.count <= this.limit;

    return {
      allowed,
      remaining,
      retryAfterSeconds: allowed
        ? 0
        : Math.max(1, Math.ceil((entry.resetTime - currentTime) / 1000)),
    };
  }

  reset(key) {
    this.windows.delete(key);
  }

  clear() {
    this.windows.clear();
  }
}

export function getClientIp({
  remoteAddress,
  forwardedFor,
  trustedProxyCidrs = [],
}) {
  if (typeof remoteAddress !== "string" || remoteAddress.length === 0) {
    throw new TypeError("remoteAddress must be a non-empty string");
  }

  if (!trustedProxyCidrs.includes(remoteAddress)) {
    return remoteAddress;
  }

  if (typeof forwardedFor !== "string" || forwardedFor.length === 0) {
    return remoteAddress;
  }

  const candidates = forwardedFor
    .split(",")
    .map((candidate) => candidate.trim())
    .filter(Boolean);

  for (let index = candidates.length - 1; index >= 0; index -= 1) {
    if (!trustedProxyCidrs.includes(candidates[index])) {
      return candidates[index];
    }
  }

  return remoteAddress;
}

const REDACTED_KEYS =
  /^(authorization|cookie|set-cookie|password|passphrase|secret|token|api[-_]key)$/i;

export function sanitizeAuditContext(value) {
  if (value === null || typeof value !== "object") {
    return value;
  }

  if (Array.isArray(value)) {
    return value.map(sanitizeAuditContext);
  }

  const result = {};
  for (const [key, nestedValue] of Object.entries(value)) {
    result[key] = REDACTED_KEYS.test(key)
      ? "[REDACTED]"
      : sanitizeAuditContext(nestedValue);
  }
  return result;
}
