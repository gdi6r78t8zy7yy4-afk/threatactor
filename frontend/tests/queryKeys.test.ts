import { describe, expect, it } from "vitest";

import { qk } from "../src/api/queryKeys";

describe("query-key taxonomy", () => {
  it("keys are hierarchical arrays rooted at the resource name", () => {
    expect(qk.auth.me[0]).toBe("auth");
    expect(qk.health.readyz[0]).toBe("health");
    expect(qk.apiTokens.all).toEqual(["api-tokens"]);
  });

  it("detail keys nest under their collection root", () => {
    const detail = qk.apiTokens.detail("tok-123");
    expect(detail).toEqual(["api-tokens", "tok-123"]);
    // Collection-root invalidation (qk.apiTokens.all) must prefix-match every detail key.
    expect(
      detail.slice(0, qk.apiTokens.all.length).every((s, i) => s === qk.apiTokens.all[i]),
    ).toBe(true);
  });

  it("no two static leaves collide", () => {
    const leaves = [
      qk.auth.me,
      qk.health.livez,
      qk.health.readyz,
      qk.apiTokens.all,
      // P9-05b: the ops backup-status feed roots at its resource name like every other key.
      qk.ops.backupStatus,
    ];
    expect(new Set(leaves.map((l) => l.join("/"))).size).toBe(leaves.length);
  });
});
