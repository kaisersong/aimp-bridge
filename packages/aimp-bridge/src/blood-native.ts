import { createHash } from "node:crypto";
import { accessSync, constants, existsSync, lstatSync, readFileSync } from "node:fs";
import { release } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import metadata from "../package.json" with { type: "json" };

function fileHash(path: string): string {
  if (!lstatSync(path).isFile()) throw Error("unexpected_native_file");
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

// Discovery only. The host (or owner) explicitly chooses a path for a new
// process. Never install software, alter a service, or retry a command here.
export function nativePath(hasTracking: boolean) {
  if (process.platform !== "darwin" || process.arch !== "arm64" ||
      Number(release().split(".")[0]) < 27 || !hasTracking) return null;
  const root = fileURLToPath(new URL(".",import.meta.url));
  const manifest = join(root,"blood-darwin-arm64.json");
  if (!existsSync(manifest)) return null;
  const entry = join(root,"aimp-bridge-blood");
  const expected = JSON.parse(readFileSync(manifest,"utf8"));
  if (expected?.version !== metadata.version || fileHash(join(root,"cli.js")) !== expected.cli ||
      fileHash(join(root,"blood-host.mjs")) !== expected.host || fileHash(entry) !== expected.binary) {
    throw Error("blood_artifact_mismatch");
  }
  accessSync(entry,constants.X_OK);
  return entry;
}
