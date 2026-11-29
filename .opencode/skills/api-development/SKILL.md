---
name: API Development
description: FastAPI conventions — routing, Pydantic contracts, error envelope, pagination, authz dependencies, audit hooks, versioning. Use when creating or modifying any backend endpoints.
---

# API Development

## Route contract (every endpoint)
1. Mounted under `/api/v1`, plural resource names, standard verbs; non-CRUD actions are explicit sub-resources (`POST /actors/{id}/assessments`).
2. Declares request + response Pydantic models — no `dict` in or out. Response models define the public shape (internal columns never leak).
3. Declares an RBAC dependency explicitly, even if it's just `require_role("analyst")`.
4. Mutations emit audit entries via the shared hook; long-running work returns a job handle (`202` + status URL), never blocks.

## Error handling
- Domain errors raised as typed exceptions in services; one central handler maps them to:
  `{"error": {"code": "actor_not_found", "message": "...", "details": {...}}}` with correct HTTP status (400/401/403/404/409/422/429/5xx).
- Validation failures return field-level details; unexpected exceptions log full context server-side, return generic message client-side.

## Query conventions
- List endpoints: cursor pagination (`limit` ≤ 100 default cap, `cursor`), explicit sort param with allow-listed fields, filters as typed query params — never raw SQL fragments from clients.
- Search uses the FTS service; results include entity type + highlight-safe snippets only.
- N+1 prevention: eager-load (`selectinload`/`joinedload`) where relationships are rendered; list responses capped and paginated always.

## Versioning & compatibility
Breaking changes ⇒ new version path, never mutate v1 semantics silently; additive fields allowed with schema bump note in the task's docs update. OpenAPI stays accurate (FastAPI generates it — verify examples render).

## Required tests per endpoint
Happy path · authz denial for each non-permitted role · validation rejection cases · not-found/conflict paths · pagination boundary. Include command + counts in your report; orchestrator re-runs them.
