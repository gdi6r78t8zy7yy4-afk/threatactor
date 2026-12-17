import { afterEach, describe, expect, it } from "vitest";
import { http, HttpResponse } from "msw";

import { server } from "./server";
import { renderApp, u } from "./utils";
import { useSession } from "../src/auth/session";
import type { WidgetDef } from "../src/api/dashboard";
import { screen, within } from "@testing-library/react";

// P9-05b backup-status widget contract (red-first): the admin-only UI surfacing of the
// ADR-028 d4 manual-check monitoring posture. The widget consumes GET /api/v1/ops/backup-status
// (delivered + verified by P9-05 — admin-only, always 200 for an authenticated admin; failure
// modes live in each leg's `state`, never HTTP errors). The PM's hard requirement: BOTH status
// files are surfaced and each leg's state is INDEPENDENTLY readable — a stale/failed `copy` leg
// while `drill` stays ok is the sole signal that the off-host leg died.
//
// State treatments (shared severity tokens, RunsPage STATUS_CLASS convention — the state WORD is
// always shown next to the colour): ok → emerald · failed → red · stale → amber ·
// not-running → slate/neutral (status file absent = opt-in profile never ran = healthy-by-posture
// on a dev stack, NEVER an error). `detail` is producer-authored and must render VERBATIM as text
// (XSS-safe — never parsed as HTML). Non-admins must never see the widget and never fire it.

const me = (role: string) => ({
  user_id: "u1",
  email: `${role}@acme.example`,
  role,
  clearance_tlp: "GREEN",
});

function authedAs(role: string) {
  server.use(
    http.get("/api/v1/auth/me", () => HttpResponse.json(me(role))),
    http.post("/api/v1/auth/refresh", () =>
      HttpResponse.json(
        { error: { code: "authentication_required", message: "no session", details: {} } },
        { status: 401 },
      ),
    ),
  );
}

/** The four P5-04 catalogue widgets — the server registry does NOT (yet) serve backup-status. */
const WIDGETS: WidgetDef[] = [
  { key: "collection-status", title: "Collection Status", description: null, default_w: 6, default_h: 3, schema_version: 1, config: {} },
  { key: "pending-edges", title: "Pending Relationships", description: null, default_w: 4, default_h: 2, schema_version: 1, config: {} },
  { key: "recent-campaigns", title: "Recent Campaigns", description: null, default_w: 4, default_h: 3, schema_version: 1, config: {} },
  { key: "top-actors", title: "Top Actors", description: null, default_w: 6, default_h: 3, schema_version: 1, config: {} },
];

/** The same catalogue PLUS backup-status — the post-seeding future state (migration follow-up). */
const WIDGETS_WITH_BACKUP: WidgetDef[] = [
  ...WIDGETS,
  { key: "backup-status", title: "Backup Status", description: "Drill + off-host copy freshness", default_w: 6, default_h: 3, schema_version: 1, config: {} },
];

const DRILL_OK = {
  state: "ok",
  ts: "2026-12-17T02:00:00Z",
  detail: "dump captured and drill restored OK (1234 rows)",
};

const BACKUP_DRILL_OK_COPY_STALE = {
  drill: DRILL_OK,
  // THE key scenario: the drill leg stays healthy while the off-host leg silently died.
  copy: {
    state: "stale",
    ts: "2026-12-14T02:00:00Z",
    detail:
      "last successful run is 259200s old — beyond the 172800s freshness window (2× the daily interval is the RUNBOOK convention)",
  },
  generated_at: "2026-12-17T03:00:00Z",
};

const BACKUP_NOT_RUNNING = {
  drill: {
    state: "not-running",
    ts: null,
    detail:
      "drill status file absent — backup sidecar (compose profile 'backups') not running (opt-in)",
  },
  copy: {
    state: "not-running",
    ts: null,
    detail:
      "copy status file absent — off-host replicator (compose profile 'offhost') not running (opt-in)",
  },
  generated_at: "2026-12-17T03:00:00Z",
};

const BACKUP_DRILL_OK_COPY_FAILED = {
  drill: DRILL_OK,
  copy: {
    state: "failed",
    ts: "2026-12-16T02:00:00Z",
    detail: "restic backup failed: repository unavailable",
  },
  generated_at: "2026-12-17T03:00:00Z",
};

const XSS_DETAIL = '<script>window.__p905bXss=1</script> & "quotes" <b>bold</b>';
const BACKUP_XSS = {
  drill: DRILL_OK,
  copy: { state: "ok", ts: "2026-12-17T02:00:00Z", detail: XSS_DETAIL },
  generated_at: "2026-12-17T03:00:00Z",
};

/** The six dashboard/board feeds every widget body hydrates from (same set as dashboard.test.tsx). */
function boardFeeds(widgetItems: WidgetDef[] = WIDGETS) {
  server.use(
    http.get("/api/v1/widgets", () =>
      HttpResponse.json({ total: widgetItems.length, items: widgetItems }),
    ),
    http.get("/api/v1/dashboard/layout", () => HttpResponse.json({ layout: [], version: 0 })),
    http.get("/api/v1/collection-runs", () =>
      HttpResponse.json({ items: [], total: 0, connectors: [] }),
    ),
    http.get("/api/v1/relationships", () => HttpResponse.json({ total: 0, items: [] })),
    http.get("/api/v1/campaigns", () => HttpResponse.json({ total: 0, items: [] })),
    http.get("/api/v1/analytics/top-actors", () =>
      HttpResponse.json({ dimension: "activity", items: [] }),
    ),
  );
}

function backupHandler(body: Record<string, unknown>, status = 200, calls: number[] = []) {
  server.use(
    http.get("/api/v1/ops/backup-status", () => {
      calls.push(1);
      return HttpResponse.json(body, { status });
    }),
  );
  return calls;
}

/** The rendered widget card (same data-widget scoping idiom as dashboard.test.tsx). */
async function backupWidget(): Promise<HTMLElement> {
  const heading = await screen.findByRole("heading", { name: "Backup Status" });
  const card = heading.closest("[data-widget]");
  if (!card) throw new Error("Backup Status card not found");
  return card as HTMLElement;
}

/**
 * Await the body fully hydrated (both legs rendered). backupWidget() resolves on the card
 * chrome as soon as it mounts, while the legs need one fetch+render tick — assertions on leg
 * content must wait for this (the gated-loading test asserts the pending state instead).
 */
async function loadedLegs(widget: HTMLElement): Promise<void> {
  await within(widget).findByRole("list", { name: /backup legs/i });
}

/** One leg's row — scoped by its exact label text, then its <li> (same closest() idiom). */
function legRow(widget: HTMLElement, label: string): HTMLElement {
  const labelEl = within(widget).getByText(label, { exact: true });
  const row = labelEl.closest("li");
  if (!row) throw new Error(`leg row for "${label}" not found`);
  return row as HTMLElement;
}

describe("backup-status widget (P9-05b)", () => {
  afterEach(() => {
    // The session store is a module-level singleton (actors.test.tsx carries the same caveat):
    // a prior test's principal would leak into the next render's first frame and could fire a
    // fetch the gating is supposed to prevent. Start every test from a null principal.
    useSession.getState().clear();
  });

  it("admin sees BOTH legs independently — drill ok while the off-host copy leg is stale", async () => {
    authedAs("admin");
    boardFeeds();
    const calls = backupHandler(BACKUP_DRILL_OK_COPY_STALE);
    renderApp("/");

    const widget = await backupWidget();
    await loadedLegs(widget);

    // Drill leg: healthy, independently readable.
    const drill = legRow(widget, "Drill");
    expect(within(drill).getByText("ok")).toHaveClass("text-emerald-400");
    expect(within(drill).getByText(DRILL_OK.detail!)).toBeInTheDocument();
    expect(within(drill).getByText(/last run:/)).toBeInTheDocument();

    // Copy leg: the dead off-host leg is visible WITHOUT the drill leg hiding it.
    const copy = legRow(widget, "Off-host copy");
    expect(within(copy).getByText("stale")).toHaveClass("text-amber-400");
    expect(
      within(copy).getByText(BACKUP_DRILL_OK_COPY_STALE.copy.detail!),
    ).toBeInTheDocument();

    // The admin fires the endpoint; the pinned card is not user-removable (it is not part of
    // the persisted layout — the server catalogue does not serve this key yet).
    expect(calls.length).toBeGreaterThanOrEqual(1);
    expect(
      within(widget).queryByRole("button", { name: /remove backup status/i }),
    ).not.toBeInTheDocument();
  });

  it("not-running legs render NEUTRAL — not an error, not attention (healthy-by-posture)", async () => {
    authedAs("admin");
    boardFeeds();
    backupHandler(BACKUP_NOT_RUNNING);
    renderApp("/");

    const widget = await backupWidget();
    await loadedLegs(widget);
    for (const label of ["Drill", "Off-host copy"]) {
      const row = legRow(widget, label);
      expect(within(row).getByText("not-running")).toHaveClass("text-slate-400");
    }
    // A 200 with not-running states is NOT an error — no alert anywhere in the card.
    expect(within(widget).queryByRole("alert")).not.toBeInTheDocument();
    expect(
      within(legRow(widget, "Drill")).getByText(BACKUP_NOT_RUNNING.drill.detail!),
    ).toBeInTheDocument();
    expect(
      within(legRow(widget, "Off-host copy")).getByText(BACKUP_NOT_RUNNING.copy.detail!),
    ).toBeInTheDocument();
  });

  it("failed leg renders attention treatment (red token) while the other leg stays readable", async () => {
    authedAs("admin");
    boardFeeds();
    backupHandler(BACKUP_DRILL_OK_COPY_FAILED);
    renderApp("/");

    const widget = await backupWidget();
    await loadedLegs(widget);
    const copy = legRow(widget, "Off-host copy");
    expect(within(copy).getByText("failed")).toHaveClass("text-red-400");
    expect(
      within(copy).getByText(BACKUP_DRILL_OK_COPY_FAILED.copy.detail!),
    ).toBeInTheDocument();
    // Independence: the healthy drill leg renders alongside the failed copy leg.
    expect(within(legRow(widget, "Drill")).getByText("ok")).toHaveClass("text-emerald-400");
  });

  it("detail renders verbatim as text — never as HTML (XSS-safe)", async () => {
    authedAs("admin");
    boardFeeds();
    backupHandler(BACKUP_XSS);
    renderApp("/");

    const widget = await backupWidget();
    await loadedLegs(widget);
    const copy = legRow(widget, "Off-host copy");
    expect(within(copy).getByText(XSS_DETAIL)).toBeInTheDocument();
    expect(widget.querySelector("script")).toBeNull();
    expect(widget.querySelector("b")).toBeNull();
    expect((window as unknown as Record<string, unknown>).__p905bXss).toBeUndefined();
  });

  it("analyst never sees the widget and the endpoint is never called", async () => {
    authedAs("analyst");
    boardFeeds();
    const calls = backupHandler(BACKUP_NOT_RUNNING);
    renderApp("/");

    // Wait for the board to fully hydrate (collection widget's empty state) so any stray
    // backup-status fetch would have fired by now.
    expect(await screen.findByText(/no collection runs yet/i)).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Backup Status" })).not.toBeInTheDocument();
    expect(calls).toHaveLength(0);
  });

  it("reader never sees the widget and the endpoint is never called", async () => {
    authedAs("reader");
    boardFeeds();
    const calls = backupHandler(BACKUP_NOT_RUNNING);
    renderApp("/");

    expect(await screen.findByText(/no collection runs yet/i)).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Backup Status" })).not.toBeInTheDocument();
    expect(calls).toHaveLength(0);
  });

  it("admin-only keys stay out of a non-admin board even when the server catalogue lists them", async () => {
    authedAs("analyst");
    boardFeeds(WIDGETS_WITH_BACKUP);
    const calls = backupHandler(BACKUP_NOT_RUNNING);
    renderApp("/");

    expect(await screen.findByText(/no collection runs yet/i)).toBeInTheDocument();
    // Not on the default board, not offered in the add-widget picker, never fetched.
    expect(screen.queryByRole("heading", { name: "Backup Status" })).not.toBeInTheDocument();
    const picker = screen.getByRole("combobox", { name: /add widget/i });
    const options = within(picker).queryAllByRole("option").map((o) => o.textContent);
    expect(options).not.toContain("Backup Status");
    expect(calls).toHaveLength(0);
  });

  it("when the server catalogue serves backup-status, admins get it as a regular grid widget", async () => {
    // The post-seeding future state: once the widget_definition catalogue serves the key, the
    // standard tile path takes over (WIDGET_BODIES registration) and the pinned card steps aside.
    authedAs("admin");
    boardFeeds(WIDGETS_WITH_BACKUP);
    const calls = backupHandler(BACKUP_DRILL_OK_COPY_STALE);
    renderApp("/");

    const widget = await backupWidget();
    await loadedLegs(widget);
    expect(within(legRow(widget, "Drill")).getByText("ok")).toBeInTheDocument();
    expect(within(legRow(widget, "Off-host copy")).getByText("stale")).toBeInTheDocument();
    expect(calls.length).toBeGreaterThanOrEqual(1);
    // Exactly ONE Backup Status card — no double render (pinned + tile).
    expect(screen.getAllByRole("heading", { name: "Backup Status" })).toHaveLength(1);
  });

  it("loading state renders while the endpoint is pending", async () => {
    authedAs("admin");
    boardFeeds();
    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    server.use(
      http.get("/api/v1/ops/backup-status", async () => {
        await gate;
        return HttpResponse.json(BACKUP_DRILL_OK_COPY_STALE);
      }),
    );
    renderApp("/");

    const widget = await backupWidget();
    expect(within(widget).getByText(/loading backup status/i)).toBeInTheDocument();

    release();
    expect(await within(widget).findByText("stale")).toHaveClass("text-amber-400");
  });

  it("error state: 500 envelope → alert + Retry refetches and renders the legs", async () => {
    authedAs("admin");
    boardFeeds();
    let n = 0;
    server.use(
      http.get("/api/v1/ops/backup-status", () => {
        n += 1;
        return n === 1
          ? HttpResponse.json(
              {
                error: { code: "internal_error", message: "Backup status unavailable", details: {} },
              },
              { status: 500 },
            )
          : HttpResponse.json(BACKUP_DRILL_OK_COPY_STALE);
      }),
    );
    renderApp("/");

    const widget = await backupWidget();
    expect(await within(widget).findByRole("alert")).toHaveTextContent("Backup status unavailable");
    // The rest of the board survives one dead feed.
    expect(screen.getByRole("heading", { name: "Dashboard" })).toBeInTheDocument();

    await u.click(within(widget).getByRole("button", { name: /retry/i }));
    expect(await within(widget).findByText("ok")).toHaveClass("text-emerald-400");
    expect(n).toBeGreaterThanOrEqual(2);
  });
});