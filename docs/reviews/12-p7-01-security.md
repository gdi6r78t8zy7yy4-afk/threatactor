# P7-01 Security Audit & Probe Suite — Self-Review (2026-12-03)

Inline per ADR-013 / user directive: this is a self-review pass, not an independent verification.

## Scope probed

| Control | Method | Result |
|---|---|---|
| Connector SSRF | `tests/test_ssrf_probes.py` — 16-case matrix: metadata IP, loopback v4/v6, RFC1918 ×3, CGNAT, unspecified, userinfo-obfuscation, non-http schemes, DNS-to-loopback hostname, redirect→metadata pivot, redirect-chain limit, public-host sanity (no over-blocking) | PASS — shared cap in `app.connectors.base` refuses all classes; redirects revalidated hop-by-hop |
| SQL injection at API boundary | `tests/test_api_security_probes.py` — tautology / stacked-query / UNION-credential-dump / time-based payloads through `?q=` | PASS — every payload is literal search text (200, filtered); table integrity verified after the storm |
| XSS posture | Backend: script payloads round-trip **verbatim** as JSON (IOCs must not be mangled). Frontend: `tests/security.test.ts` CI-greps for `dangerouslySetInnerHTML` / `innerHTML=` / `eval(` / `new Function(` across all of src | PASS — zero raw-HTML sinks; React default escaping is the only renderer |
| Authz manifest completeness | Meta-test adds a synthetic route in-process and asserts it appears as *undeclared* against `tests/authz_manifest.json` (78 routes) | PASS — gate provably fires on undeclared endpoints |
| Transport hardening | New `SecurityHeadersMiddleware`, outermost: `nosniff`, `X-Frame-Options: DENY`, `no-referrer` — asserted on success AND error responses (401/404 included) | Implemented this task (was the one genuinely missing control) |
| Malformed/traversal path ids | Encoded traversal, malformed UUIDs, script text in path params | PASS — never ≥500; Starlette's 307 slash-normalization observed and accepted as benign |

## Findings

1. **KI-019 (new, Minor/Open):** SSRF cap resolves DNS at validation time; httpx re-resolves at
   connect time → theoretical rebinding window. Connector base URLs are admin-configured, so the
   risk is contained; proper fix (connect-by-pinned-IP) documented in KNOWN_ISSUES.md.
2. **CSRF enforcement works:** the probe harness itself was refused 403 on state-changing calls
   until it sent `X-CSRF-Token` — evidence the double-submit guard is live, not decorative.
3. No injection or XSS defects found at the boundary; no over-blocking in the SSRF cap (public
   hosts still pass).

## Honest notes

- Most probes are **green-on-arrival by design** — they convert existing guarantees into permanent
  regression nets. The single genuine red was the missing security headers middleware.
- Two probe assertions were corrected mid-cycle where *my tests* over-constrained legitimate
  behaviour (CSRF header omission; status-set too narrow for auth-rejected paths). Production
  code was never weakened to satisfy a test.
