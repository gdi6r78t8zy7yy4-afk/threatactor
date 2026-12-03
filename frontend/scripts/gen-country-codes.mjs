// Regenerates src/assets/countryCodes.ts from src/assets/world.geo.json.
// Requires i18n-iso-countries as a DEV-time tool only (npm i -D i18n-iso-countries, run, remove).
import { readFileSync, writeFileSync } from "node:fs";
import countries from "i18n-iso-countries";
import enLocale from "i18n-iso-countries/langs/en.json" with { type: "json" };

countries.registerLocale(enLocale);
const geo = JSON.parse(readFileSync("src/assets/world.geo.json", "utf8"));

const byCode = {};
for (const f of geo.features) {
  const name = f.properties?.name;
  if (!name) continue;
  const code = countries.getAlpha2Code(name, "en") || countries.toAlpha2(name);
  if (code && typeof code === "string" && /^[A-Z]{2}$/.test(code)) byCode[code] = name;
}

const out =
  "/**\n * Generated once from src/assets/world.geo.json via i18n-iso-countries — ISO 3166-1 alpha-2\n" +
  " * to the exact feature name used by that GeoJSON. Regenerate with scripts/gen-country-codes.mjs.\n */\n\n" +
  "export const FEATURE_NAME_BY_ISO2: Record<string, string> = " +
  JSON.stringify(byCode, null, 2) +
  ";\n";
writeFileSync("src/assets/countryCodes.ts", out);
console.log(`wrote ${Object.keys(byCode).length} mappings`);
