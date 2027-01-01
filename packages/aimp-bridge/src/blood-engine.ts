import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { isDeepStrictEqual } from "node:util";
import lock from "../blood/bridge.lock.json" with { type: "json" };
import type { FriendDirectory } from "./client.ts";

// esbuild folds the entire module into the signed / hashed CLI and SDK. Source
// tests read the exact same bytes from disk. No runtime fetch or secondary CLI.
declare const __AIMP_BLOOD_WASM__: string;
type ABI = WebAssembly.Exports & {
  memory: WebAssembly.Memory;
  aimp_abi(): number;
  __wasm_call_ctors(): void;
  blood_alloc(bytes: number, align: number): number;
  blood_free(ptr: number, bytes: number): void;
  aimp_plan(ptr: number, size: number, out: number, cap: number): number;
};
let compiled: WebAssembly.Module | undefined;
const MAX_INPUT = 1024 * 1024;
const MAX_OUTPUT = 4096;

export function verifiedModule(bytes: Uint8Array<ArrayBuffer>) {
  if (createHash("sha256").update(bytes).digest("hex") !== lock.sha256) {
    throw Error("blood_integrity_failed");
  }
  const module = new WebAssembly.Module(bytes);
  if (WebAssembly.Module.imports(module).length) throw Error("blood_imports_forbidden");
  return module;
}

export function projectDirectory(input: Uint8Array): unknown {
  if (input.length === 0 || input.length > MAX_INPUT) throw Error("blood_invalid_size");
  compiled ??= verifiedModule(typeof __AIMP_BLOOD_WASM__ === "string"
    ? Buffer.from(__AIMP_BLOOD_WASM__, "base64")
    : readFileSync(new URL("../blood/bridge.wasm", import.meta.url)));
  // Reuse only the compiled code. An instance never spans calls or accounts.
  const wasm = new WebAssembly.Instance(compiled).exports as ABI;
  wasm.__wasm_call_ctors();
  if (wasm.aimp_abi() !== 1) throw Error("blood_abi_mismatch");
  const ptr = wasm.blood_alloc(input.length,16) >>> 0;
  const out = wasm.blood_alloc(MAX_OUTPUT,16) >>> 0;
  if (!ptr || !out) throw Error("blood_memory_limit");
  new Uint8Array(wasm.memory.buffer,ptr,input.length).set(input);
  const length = wasm.aimp_plan(ptr,input.length,out,MAX_OUTPUT) >>> 0;
  if (!length || length > MAX_OUTPUT) throw Error("blood_invalid_plan");
  const result = new TextDecoder("utf-8",{fatal:true}).decode(new Uint8Array(wasm.memory.buffer,out,length));
  wasm.blood_free(out,MAX_OUTPUT);
  wasm.blood_free(ptr,input.length);
  return JSON.parse(result);
}

export function checkedPlan<T>(data: FriendDirectory, self: string, peer: string, requested: "L2" | "L3",
  now: number, portable: T): T {
  // Select the portable plan before invoking the candidate for hosts without
  // Wasm or directories above the Wasm limit. Neither path does I/O or signs.
  if (typeof WebAssembly === "undefined") return portable;
  const input = Buffer.from(JSON.stringify({ data, self, peer, requested, now }));
  if (input.length > MAX_INPUT) return portable;
  const plan = projectDirectory(input);
  if (!isDeepStrictEqual(plan,portable)) throw Error("blood_projection_mismatch");
  return plan as T;
}
