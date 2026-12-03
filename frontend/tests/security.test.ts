/**
 * P7-01 boundary guard: the API returns analyst-authored text that can contain script payloads
 * (they are IOCs — stored verbatim by design, see backend/tests/test_api_security_probes.py).
 * Safety therefore rests entirely on React's default escaping; any raw-HTML sink would break it.
 * This grep test makes that dependency explicit and CI-enforced rather than folklore.
 */

import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

function sourceFiles(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) return sourceFiles(p);
    return /\.(tsx?|jsx?)$/.test(name) ? [p] : [];
  });
}

describe("rendering boundary (P7-01)", () => {
  it("contains no raw-HTML sinks anywhere in src", () => {
    const offenders = sourceFiles(join(__dirname, "..", "src")).filter((f) =>
      /dangerouslySetInnerHTML|innerHTML\s*=|eval\(|new Function\(/.test(readFileSync(f, "utf8")),
    );
    expect(offenders).toEqual([]);
  });
});
