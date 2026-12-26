import test from "node:test";
import assert from "node:assert/strict";

import {
  DEFAULT_SECURITY_HEADERS,
  RateLimiter,
  applySecurityHeaders,
  constantTimeEquals,
  getClientIp,
  sanitizeAuditContext,
} from "../src/security.js";

test("applySecurityHeaders sets defensive defaults", () => {
  const headers = new Headers();
  applySecurityHeaders(headers);

  for (const [name, value] of Object.entries(DEFAULT_SECURITY_HEADERS)) {
    assert.equal(headers.get(name), value);
  }

  assert.equal(headers.get("X-Frame-Options"), "DENY");
});

test("constantTimeEquals rejects unequal values", () => {
  assert.equal(constantTimeEquals("shared-secret", "shared-secret"), true);
  assert.equal(constantTimeEquals("shared-secret", "another-secret"), false);
  assert.equal(constantTimeEquals(null, "shared-secret"), false);
});

test("RateLimiter blocks requests over the limit", () => {
  let time = 1000;
  const limiter = new RateLimiter({
    limit: 2,
    windowMs: 10_000,
    now: () => time,
  });

  assert.equal(limiter.consume("client").allowed, true);
  assert.equal(limiter.consume("client").allowed, true);
  assert.equal(limiter.consume("client").allowed, false);
  assert.equal(limiter.consume("client").retryAfterSeconds, 10);

  time += 10_000;
  assert.equal(limiter.consume("client").allowed, true);
});

test("getClientIp rejects forwarded headers from untrusted remotes", () => {
  assert.equal(
    getClientIp({
      remoteAddress: "198.51.100.20",
      forwardedFor: "203.0.113.9",
      trustedProxyCidrs: ["10.0.0.5"],
    }),
    "198.51.100.20",
  );
});

test("getClientIp uses forwarded data only from a trusted proxy", () => {
  assert.equal(
    getClientIp({
      remoteAddress: "10.0.0.5",
      forwardedFor: "203.0.113.9, 10.0.0.5",
      trustedProxyCidrs: ["10.0.0.5"],
    }),
    "203.0.113.9",
  );
});

test("sanitizeAuditContext redacts sensitive keys recursively", () => {
  const value = sanitizeAuditContext({
    authorization: "Bearer token",
    nested: {
      password: "secret",
      requestId: "req-123",
    },
  });

  assert.deepEqual(value, {
    authorization: "[REDACTED]",
    nested: {
      password: "[REDACTED]",
      requestId: "req-123",
    },
  });
});
