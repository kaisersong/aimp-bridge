// Optional JavaScript SDK discovery. CLI, MCP and services run directly from
// the native executable. Discovery never installs or starts a process.
import { createHash } from "node:crypto";
import { accessSync, constants, existsSync, lstatSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import metadata from "../package.json" with { type: "json" };

export function nativePath() {
  const os = process.platform === "win32" ? "windows" : process.platform === "darwin" ? "macos" : process.platform;
  const target = os + "-" + process.arch;
  const root = fileURLToPath(new URL(".", import.meta.url));
  const manifest = join(root,"native.json");
  if (!existsSync(manifest)) return null;
  const entry = join(root,"native",target,os==="windows"?"aimp-bridge.exe":"aimp-bridge");
  const expected = JSON.parse(readFileSync(manifest,"utf8"));
  if (expected?.version !== metadata.version || !expected?.binaries?.[target] || !lstatSync(entry).isFile() ||
      createHash("sha256").update(readFileSync(entry)).digest("hex") !== expected.binaries[target]) {
    throw Error("blood_artifact_mismatch");
  }
  accessSync(entry,constants.X_OK);
  return entry;
}
