import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { http, HttpResponse } from "msw";

import { apiJson, ApiError, setSessionLostHandler } from "../src/api/client";
import { server } from "./server";

const calls: string[] = [];

beforeEach(() => {
  calls.length = 0;
  document.cookie = "csrf_token=csrf-abc-123; path=/";
});
afterEach(() => setSessionLostHandler(null));

describe("CSRF double-submit", () => {
  it("attaches X-CSRF-Token from the csrf_token cookie on state-changing requests", async () => {
    server.use(
      http.post("/api/v1/things", ({ request }) => {
        calls.push(request.headers.get("X-CSRF-Token") ?? "MISSING");
        return HttpResponse.json({ ok: true });
      }),
    );
    await apiJson("/api/v1/things", { method: "POST", body: JSON.stringify({}) });
    expect(calls).toEqual(["csrf-abc-123"]);
  });

  it("does not attach the header on GET", async () => {
    server.use(
      http.get("/api/v1/things", ({ request }) => {
        calls.push(request.headers.get("X-CSRF-Token") ?? "MISSING");
        return HttpResponse.json([]);
      }),
    );
    await apiJson("/api/v1/things");
    expect(calls).toEqual(["MISSING"]);
  });

  it("sends cookies (credentials: include)", async () => {
    // msw/node does not surface RequestInit.credentials on the intercepted request, so wrap
    // the patched fetch to observe what the client actually passed.
    const mswFetch = globalThis.fetch;
    const spy = vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      calls.push(init?.credentials ?? "MISSING");
      return mswFetch(input, init);
    });
    server.use(http.get("/api/v1/auth/me", () => HttpResponse.json({ user_id: "u1" })));
    await apiJson("/api/v1/auth/me");
    spy.mockRestore();
    expect(calls).toEqual(["include"]);
  });
});

describe("transparent single refresh", () => {
  it("on 401, refreshes once and retries the original request", async () => {
    let meCalls = 0;
    let refreshCalls = 0;
    server.use(
      http.get("/api/v1/auth/me", () => {
        meCalls += 1;
        if (meCalls === 1) {
          return HttpResponse.json(
            { error: { code: "authentication_required", message: "Session expired.", details: {} } },
            { status: 401 },
          );
        }
        return HttpResponse.json({ user_id: "u1", role: "admin" });
      }),
      http.post("/api/v1/auth/refresh", () => {
        refreshCalls += 1;
        return HttpResponse.json({ user_id: "u1", role: "admin" });
      }),
    );
    const me = await apiJson<{ user_id: string }>("/api/v1/auth/me");
    expect(me.user_id).toBe("u1");
    expect(refreshCalls).toBe(1);
  });

  it("concurrent 401s trigger exactly ONE refresh (single-flight)", async () => {
    let refreshCalls = 0;
    // jsdom fetch has no cookie jar, so 'rotation happened' is modelled by a flag the
    // refresh handler flips — mimics the browser swapping in new access/refresh cookies.
    let sessionFresh = false;
    const guarded = () =>
      sessionFresh
        ? HttpResponse.json({ ok: true })
        : HttpResponse.json(
            { error: { code: "authentication_required", message: "x", details: {} } },
            { status: 401 },
          );
    server.use(
      http.get("/api/v1/a", guarded),
      http.get("/api/v1/b", guarded),
      http.post("/api/v1/auth/refresh", () => {
        refreshCalls += 1;
        sessionFresh = true;
        return HttpResponse.json({ user_id: "u1" });
      }),
    );
    // Both requests see a stale access token simultaneously.
    await Promise.all([apiJson("/api/v1/a"), apiJson("/api/v1/b")]);
    expect(refreshCalls).toBe(1);
  });

  it("revoked family: refresh fails -> ApiError + session-lost handler invoked, no retry loop", async () => {
    let lost = 0;
    setSessionLostHandler(() => {
      lost += 1;
    });
    let meCalls = 0;
    server.use(
      http.get("/api/v1/auth/me", () => {
        meCalls += 1;
        return HttpResponse.json(
          { error: { code: "authentication_required", message: "x", details: {} } },
          { status: 401 },
        );
      }),
      http.post("/api/v1/auth/refresh", () =>
        HttpResponse.json(
          { error: { code: "authentication_required", message: "Invalid refresh token.", details: {} } },
          { status: 401 },
        ),
      ),
    );
    await expect(apiJson("/api/v1/auth/me")).rejects.toThrow(ApiError);
    expect(meCalls).toBe(1); // no retry after failed refresh
    expect(lost).toBe(1);
  });

  it("login endpoint itself is never refresh-retried", async () => {
    let refreshCalls = 0;
    server.use(
      http.post("/api/v1/auth/login", () =>
        HttpResponse.json(
          { error: { code: "authentication_required", message: "Invalid email or password.", details: {} } },
          { status: 401 },
        ),
      ),
      http.post("/api/v1/auth/refresh", () => {
        refreshCalls += 1;
        return HttpResponse.json({});
      }),
    );
    await expect(
      apiJson("/api/v1/auth/login", { method: "POST", body: JSON.stringify({}) }),
    ).rejects.toThrow(ApiError);
    expect(refreshCalls).toBe(0);
  });
});

describe("error envelope mapping", () => {
  it("parses code + message from the standard envelope", async () => {
    server.use(
      http.get("/api/v1/boom", () =>
        HttpResponse.json(
          { error: { code: "permission_denied", message: "You do not have permission.", details: {} } },
          { status: 403 },
        ),
      ),
    );
    const err = await apiJson("/api/v1/boom").catch((e) => e as ApiError);
    expect(err).toBeInstanceOf(ApiError);
    expect((err as ApiError).status).toBe(403);
    expect((err as ApiError).code).toBe("permission_denied");
    expect((err as ApiError).message).toBe("You do not have permission.");
  });
});


describe("refresh network resilience (KI-011)", () => {
  /** Wraps msw fetch: rejects the first `failCount` calls to /auth/refresh with a
   *  network-level error (no HTTP response), counts every refresh attempt. */
  function flakyRefresh(failCount: number) {
    const mswFetch = globalThis.fetch;
    let refreshCalls = 0;
    const spy = vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      if (String(input).includes("/api/v1/auth/refresh")) {
        refreshCalls += 1;
        if (refreshCalls <= failCount) return Promise.reject(new TypeError("Failed to fetch"));
      }
      return mswFetch(input, init);
    });
    return { spy, getRefreshCalls: () => refreshCalls };
  }

  it("transient network failure on refresh retries ONCE and succeeds", async () => {
    let meCalls = 0;
    server.use(
      http.get("/api/v1/auth/me", () => {
        meCalls += 1;
        if (meCalls === 1)
          return HttpResponse.json(
            { error: { code: "authentication_required", message: "Expired.", details: {} } },
            { status: 401 },
          );
        return HttpResponse.json({ user_id: "u1", email: "a@b.c", role: "analyst", clearance_tlp: "CLEAR" });
      }),
      http.post("/api/v1/auth/refresh", () => new Response(null, { status: 204 })),
    );
    const lost = vi.fn();
    setSessionLostHandler(lost);
    const flaky = flakyRefresh(1); // first refresh attempt: network-level failure only
    try {
      const me = await apiJson<{ user_id: string }>("/api/v1/auth/me");
      expect(me.user_id).toBe("u1");
    } finally {
      flaky.spy.mockRestore();
    }
    expect(flaky.getRefreshCalls()).toBe(2); // exactly one retry after the transient failure
    expect(lost).not.toHaveBeenCalled();
  });

  it("refresh network failure twice -> exactly one retry, then session lost", async () => {
    server.use(
      http.get("/api/v1/auth/me", () =>
        HttpResponse.json(
          { error: { code: "authentication_required", message: "Expired.", details: {} } },
          { status: 401 },
        ),
      ),
    );
    const lost = vi.fn();
    setSessionLostHandler(lost);
    const flaky = flakyRefresh(2); // both attempts network-level failures
    try {
      await expect(apiJson("/api/v1/auth/me")).rejects.toBeInstanceOf(ApiError);
    } finally {
      flaky.spy.mockRestore();
    }
    expect(flaky.getRefreshCalls()).toBe(2); // no third attempt — bounded retry
    expect(lost).toHaveBeenCalledTimes(1);
  });

  it("refresh HTTP 401 ends session immediately with NO network retry", async () => {
    server.use(
      http.get("/api/v1/auth/me", () =>
        HttpResponse.json(
          { error: { code: "authentication_required", message: "Expired.", details: {} } },
          { status: 401 },
        ),
      ),
      http.post("/api/v1/auth/refresh", () =>
        HttpResponse.json(
          { error: { code: "authentication_required", message: "Invalid refresh token.", details: {} } },
          { status: 401 },
        ),
      ),
    );
    const lost = vi.fn();
    setSessionLostHandler(lost);
    const flaky = flakyRefresh(0); // no injected network failures — pure HTTP path
    try {
      await expect(apiJson("/api/v1/auth/me")).rejects.toBeInstanceOf(ApiError);
    } finally {
      flaky.spy.mockRestore();
    }
    expect(flaky.getRefreshCalls()).toBe(1); // fail-closed: definitive 401 never retried
    expect(lost).toHaveBeenCalledTimes(1);
  });
});
