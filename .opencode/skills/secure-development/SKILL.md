---
name: Secure Development
description: Security requirements for code in this repo — authn/authz, injection and XSS prevention, SSRF caps for connectors, secrets hygiene, audit logging, TLP preservation. Use when writing or reviewing any backend/frontend/infra code.
---

# Secure Development

## Authentication & authorisation
- Passwords hashed with argon2; JWT access (short-lived) + refresh rotation; httpOnly+Secure+SameSite cookies where browser-based.
- **Every** route declares an RBAC dependency — no implicit public endpoints except health/auth/registration-if-configured. Denial tests required per role matrix in the task's test set.
- Least privilege: DB roles per service (api can't truncate; worker can't drop); secrets injected via env only, never baked into images or committed (`.env` gitignored; `.env.example` documents every var).

## Input/output hardening
- All input validated at the boundary with Pydantic schemas (types, lengths, enums, ranges) before touching services.
- SQL: SQLAlchemy ORM/Core parameterisation only — string-built SQL is a Critical finding.
- XSS: React escaping by default; any `dangerouslySetInnerHTML` needs sanitiser + justification comment. Log lines containing user data are structured/escaped.
- CSRF: state-changing endpoints require non-guessable token or SameSite=Strict/Lax cookie strategy, documented per auth mode.

## Connector-specific (SSRF & hostile data)
- Outbound fetches only to configured allow-listed hosts; block private/link-local ranges and metadata IPs unless explicitly configured as a trusted instance (MISP on-prem).
- Response size caps + timeouts on every request; decompression limits; no deserialisation beyond declared formats (json/xml parsers with entity expansion disabled).

## Data protection & audit
- Audit-log every mutation: actor id, action, target, before/after hash where cheap, timestamp, source ip. Auth events logged too.
- TLP markings enforced at export/report boundaries — a report at TLP:CLEAR must provably contain no AMBER+STRICT/RED content (test this).
- Rate limiting on auth + search endpoints; generic limits elsewhere. Security headers set; CORS strict allow-list, never `*` with credentials.

## Verification before "done"
ruff + bandit clean · pip-audit/npm audit reviewed (new vulns = findings) · authz denial tests green · secrets scan of diff · for connectors: SSRF guard test proving non-allowlisted host is refused. Report the commands run — claims without execution are rejected in review.
