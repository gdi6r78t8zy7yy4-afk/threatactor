/**
 * Single API entry point for the SPA. Guarantees (tested in tests/apiClient.test.ts):
 *  - credentials: include on every call (httpOnly session cookies, ADR-009);
 *  - X-CSRF-Token double-submit header auto-attached to all state-changing requests;
 *  - on a 401 envelope: ONE transparent refresh attempt (single-flight across concurrent
 *    callers), then one retry. Revoked family → session-lost handler + no retry loop.
 *  - non-ok responses map onto ApiError carrying the envelope's code/message only — raw
 *    `details` are never surfaced to the UI layer.
 */

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
  }
}

/** Paths that must never trigger the refresh-retry loop (avoid recursion). */
const AUTH_FREE_PATHS = new Set(["/api/v1/auth/login", "/api/v1/auth/refresh"]);

let sessionLostHandler: (() => void) | null = null;
export function setSessionLostHandler(handler: (() => void) | null): void {
  sessionLostHandler = handler;
}

function csrfToken(): string | null {
  const match = document.cookie.match(/(?:^|;\s*)csrf_token=([^;]*)/);
  return match ? decodeURIComponent(match[1]) : null;
}

async function rawFetch(path: string, init: RequestInit = {}): Promise<Response> {
  const headers = new Headers(init.headers);
  if (init.method && init.method.toUpperCase() !== "GET") {
    const token = csrfToken();
    if (token) headers.set("X-CSRF-Token", token);
    if (!headers.has("Content-Type")) headers.set("Content-Type", "application/json");
  }
  return fetch(path, { ...init, credentials: "include", headers });
}

async function toApiError(res: Response): Promise<ApiError> {
  let code = "internal_error";
  let message = "An unexpected error occurred.";
  try {
    const body = (await res.json()) as { error?: { code?: string; message?: string } };
    if (body.error) {
      code = body.error.code ?? code;
      message = body.error.message ?? message; // `details` deliberately ignored — internals.
    }
  } catch {
    /* non-JSON response: keep safe defaults, never echo raw content */
  }
  return new ApiError(res.status, code, message);
}

let refreshInFlight: Promise<boolean> | null = null;

/** Rotate the session once; concurrent callers share ONE attempt (single-flight).

 KI-011: a network-level failure (fetch rejects — no HTTP response at all) is retried exactly
 ONCE before ending the session. A definitive HTTP answer (4xx/reuse) is NEVER retried: replaying
 a refresh token that the server already rejected risks tripping family-revocation on a live
 session, so fail-closed stays fail-closed. */
function refreshSession(): Promise<boolean> {
  if (!refreshInFlight) {
    const attempt = async (): Promise<boolean | null> => {
      try {
        const res = await rawFetch("/api/v1/auth/refresh", { method: "POST" });
        return res.ok; // false = definitive rejection by the server — no retry.
      } catch {
        return null; // transport failure, distinguishable from a server-side NO.
      }
    };
    refreshInFlight = (async () => {
      let outcome = await attempt();
      if (outcome === null) outcome = await attempt(); // exactly one retry, network-level only
      if (outcome !== true) sessionLostHandler?.();
      return outcome === true;
    })().finally(() => {
      refreshInFlight = null;
    });
  }
  return refreshInFlight;
}

export async function apiJson<T>(path: string, init: RequestInit = {}): Promise<T> {
  let res = await rawFetch(path, init);
  if (res.status === 401 && !AUTH_FREE_PATHS.has(path)) {
    const rotated = await refreshSession();
    if (!rotated) throw await toApiError(res); // no retry: family is dead.
    res = await rawFetch(path, init); // exactly one transparent retry with fresh cookies.
  }
  if (!res.ok) throw await toApiError(res);
  if (res.status === 204) return undefined as T;
  return (await res.json()) as T;
}

export interface Principal {
  user_id: string;
  email: string;
  role: "admin" | "analyst" | "reader";
  clearance_tlp: string;
}
