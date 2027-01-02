import { createHash } from "node:crypto";
import { isDeepStrictEqual } from "node:util";
import lock from "../blood/bridge.lock.json" with { type: "json" };
import type { FriendDirectory } from "../src/client.ts";

import { projectDirectory } from "../src/blood-engine.ts";

export function verifiedModule(bytes: Uint8Array<ArrayBuffer>) {
  if (createHash("sha256").update(bytes).digest("hex") !== lock.sha256) {
    throw Error("blood_integrity_failed");
  }
  const module = new WebAssembly.Module(bytes);
  if (WebAssembly.Module.imports(module).length) throw Error("blood_imports_forbidden");
  return module;
}

export function checkedPlan<T>(data: FriendDirectory, self: string, peer: string, requested: "L2" | "L3",
  now: number, portable: T): T {
  // Differential test oracle only. No successful path around an unavailable engine.
  const input = Buffer.from(JSON.stringify({ data, self, peer, requested, now }));
  const plan = projectDirectory(input);
  if (!isDeepStrictEqual(plan,portable)) throw Error("blood_projection_mismatch");
  return plan as T;
}
