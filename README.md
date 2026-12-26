# Defense-System-for-your-page

A small, dependency-free defensive security library for Node.js applications.

## Features

- HTTP security response headers
- in-memory rate limiting
- constant-time secret comparison
- trusted-proxy IP extraction
- audit-context redaction

The implementation is defensive only. It does not provide exploitation,
credential theft, persistence, scanning, or denial-of-service features.

## Use

```js
import {
  applySecurityHeaders,
  getClientIp,
  RateLimiter,
  sanitizeAuditContext,
} from "./src/security.js";

const limiter = new RateLimiter({ limit: 100, windowMs: 60_000 });

const headers = new Headers();
applySecurityHeaders(headers);

const decision = limiter.consume("192.0.2.10");
if (!decision.allowed) {
  console.log(`Retry in ${decision.retryAfterSeconds} seconds`);
}

const ip = getClientIp({
  remoteAddress: "10.0.0.5",
  forwardedFor: "203.0.113.9, 10.0.0.5",
  trustedProxyCidrs: ["10.0.0.5"],
});

console.log(sanitizeAuditContext({
  ip,
  authorization: "Bearer sensitive",
}));
```

`trustedProxyCidrs` is currently an exact allowlist of proxy addresses. Replace
it with CIDR-aware parsing before using this in a large or distributed network.

## Development

```sh
npm test
npm run check
```

See [CLAUDE.md](./CLAUDE.md) for the full implementation requirements.
