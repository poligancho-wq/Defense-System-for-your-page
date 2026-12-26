# Claude Instructions - Defense System

## Objective

Build a production-oriented defensive security system for this repository.
The system must detect, block, log, and report abusive or malicious activity
against a web application. It must only operate with authorized traffic and
must not include intrusion, exploitation, malware, credential theft, or
evasion techniques.

## Architecture

1. Use a modular design with separate components for:
   - request validation
   - rate limiting
   - abuse detection
   - IP reputation
   - audit logging
   - alerting
   - configuration
2. Keep security rules reusable and framework-independent.
3. Fail securely: on an internal error, reject or degrade suspicious requests
   without leaking security details.
4. Do not expose secrets, internal paths, stack traces, raw payloads, or
   internal rule names to users.

## Minimum protections

Implement the following defensive controls:

- strict schema and size validation for request bodies and headers
- rate limits by IP and authenticated principal
- progressive throttling for repeated violations
- protection against abuse patterns such as:
  - excessive request frequency
  - repeated invalid authentication attempts
  - repeated not-found or invalid-path requests
  - oversized payloads
  - malformed HTTP data
- allowlists for trusted origins and proxy headers
- securely parse forwarded-IP headers only from configured trusted proxies
- constant-time comparison for authentication secrets
- CSRF protection for state-changing browser requests
- secure, HttpOnly, Secure, and SameSite cookies
- security headers with an appropriate Content-Security-Policy
- audit events that contain timestamps, request identifiers, event types,
  risk levels, and sanitized context
- automatic account and IP alerting for severe abuse

## Secure coding requirements

- Parameterize database queries.
- Escape output according to its context.
- Reject unknown fields when strict request schemas are appropriate.
- Use centralized and allowlisted validation for URLs and redirects.
- Use cryptographically secure random identifiers and secrets.
- Store password hashes with Argon2id or a similarly strong algorithm.
- Rotate secrets and support environment-based configuration.
- Never place credentials in source code or logs.
- Keep dependencies pinned and scanable.
- Add unit and integration tests for every security rule.
- Include test cases for bypasses, malformed input, and trusted-proxy handling.

## Privacy and operations

- Minimize collected personal data.
- Retain logs only for a documented, configurable period.
- Redact API keys, authorization headers, cookies, passwords, and personal
  identifiers from logs.
- Do not fingerprint or block users using unsupported discriminatory criteria.
- Provide administrative controls to review, unblock, and export audit events.
- Make blocking decisions explainable and reversible.

## Rejection rules

Do not create:

- intrusion or payload-generation tools
- brute-force or credential-stuffing tools
- exploit payloads
- malware or persistence mechanisms
- unauthorized scanning or denial-of-service features
- instructions for bypassing authentication or access controls
- instructions for evading a security system

## Required deliverables

Before completing implementation:

1. Add a README section explaining deployment and configuration.
2. Add executable tests for all core protections.
3. Add a sample safe configuration for development.
4. Ensure the project passes formatting, type-checking, and test commands.
5. Document threat assumptions and known limitations.
6. Run a final diff review and report the exact verification commands used.

## Definition of done

The implementation is complete when:

- malicious and malformed input are handled deterministically
- every security decision produces an auditable event
- legitimate traffic remains functional under expected load
- no security-sensitive data is returned or logged
- automated tests cover positive, negative, and bypass-attempt scenarios
- dependencies and CI workflows complete without known critical findings
