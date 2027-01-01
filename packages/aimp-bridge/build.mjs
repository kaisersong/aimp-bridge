import { build } from "esbuild";
import { chmodSync, mkdirSync, readFileSync, rmSync } from "node:fs";
import { resolve } from "node:path";

const distDir = resolve(process.cwd(), "dist");
rmSync(distDir, { recursive: true, force: true });
mkdirSync(distDir, { recursive: true });

const common = {
  bundle: true,
  define: { __AIMP_BLOOD_WASM__: JSON.stringify(readFileSync("blood/bridge.wasm","base64")) },
  platform: "node",
  format: "esm",
  target: "node20",
  external: ["ws"],
  sourcemap: true,
  logLevel: "info",
};

await build({
  ...common,
  entryPoints: ["src/index.ts"],
  outfile: "dist/index.js",
});

await build({
  ...common,
  entryPoints: ["src/cli.ts"],
  outfile: "dist/cli.js",
});

chmodSync(resolve(distDir, "cli.js"), 0o755);
