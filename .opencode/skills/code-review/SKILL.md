---
name: Code Review
description: Structured review procedure — architecture fit, correctness vs acceptance criteria, security, performance, error handling, test quality, docs. Severity-graded findings that gate DONE. Use for every REVIEW-status task.
---

# Code Review

Review order (stop and REJECT early on Criticals): diff first, then run tests yourself, then walk the checklist below against changed files. Judge the code as if it will run in front of analysts making real decisions.

## Checklist
1. **Architecture fit:** matches `docs/ARCHITECTURE.md` module boundaries? New deps justified (ADR-worthy ones recorded)? No logic duplicated where a service exists?
2. **Correctness vs acceptance criteria:** each criterion in `docs/TASKS.md` traced to code + test. Missing = Major minimum.
3. **Error handling:** no swallowed exceptions (`except: pass`), typed domain errors mapped centrally, partial-failure paths (connectors!) leave consistent state, retries bounded with backoff+jitter.
4. **Security (secure-development skill):** authz dependency on every new route + denial test; parameterised queries only; input validated at boundary; XSS-safe rendering of analyst text; connector SSRF allow-list + size caps; no secrets in diff/logs; audit hooks on mutations.
5. **Performance:** N+1s checked (eager loads where rendered), unbounded queries absent, pagination enforced, indexes for new query patterns, frontend route-splitting for heavy views.
6. **Data integrity:** provenance columns populated; history append-only respected; idempotent ingestion verified by a test; TLP markings preserved through the change.
7. **Test quality:** tests assert behaviour not mock choreography; TDD order visible in git log (`[test]` before `[feat]`); negative cases present (esp. "weak correlation must NOT create attribution"); no weakened/skipped existing tests.
8. **Maintainability:** naming consistent with surrounding code, dead code removed, comments explain *why* where non-obvious, docs/ADR updated per AGENTS.md §8.

## Severity & verdicts
- **Critical** (blocks): security hole, data loss/integrity break, authz missing, fake/weakened tests, criterion unimplemented.
- **Major** (blocks): error-path gap causing corruption/stalls, perf footgun on hot path, provenance/marking dropped, misleading analytical presentation (e.g. proximity implying attribution).
- **Minor** (non-blocking): style, naming, small clarity — list them; they don't gate DONE.

Verdict format: findings table (ID · severity · file:line · issue · suggested fix) + `APPROVE | APPROVE_WITH_MINORS | REJECT`. State explicitly which commands you re-ran and their counts. You never approve your own implementation work — flag conflicts to the orchestrator instead.
