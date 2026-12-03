/**
 * One-time ECharts world-map registration (P5-07 targeting choropleth). The GeoJSON is bundled
 * (?raw import, parsed lazily on first use) so the app never depends on an external tile server;
 * country codes resolve through the generated FEATURE_NAME_BY_ISO2 table.
 */

import { registerMap } from "echarts";

import worldGeoRaw from "../assets/world.geo.json?raw";
import { FEATURE_NAME_BY_ISO2 } from "../assets/countryCodes";

let registered = false;

export function ensureWorldMap(): void {
  if (registered) return;
  // ?raw gives an opaque string; registerMap wants echarts' GeoJSON input type — parse once,
  // cast at this boundary (shape is a validated FeatureCollection in assets/).
  const geo = JSON.parse(worldGeoRaw) as unknown as Parameters<typeof registerMap>[1];
  registerMap("world", geo);
  registered = true;
}

export { FEATURE_NAME_BY_ISO2 };
