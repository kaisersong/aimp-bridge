import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { copyFileSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = dirname(fileURLToPath(import.meta.url));
const mode = process.argv[2] ?? "--check";
assert(["--check","--build","--reproduce","--native"].includes(mode));
const files = [
  join(root, "../../protocol/blood/decisions.blood"),
  ...readdirSync(join(root, "core")).filter(p => p.endsWith(".blood")).sort().map(p => join(root, "core", p)),
];
const sha = data => createHash("sha256").update(data).digest("hex");
const target = join(root,"bridge.wasm");
const lockfile = join(root,"bridge.lock.json");
const temp = mkdtempSync(join(tmpdir(),"aimp-bridge-blood-"));
try {
  const names = new Set();
  const sources = {};
  for (const file of files) {
    const name = file.split("/").at(-1);
    assert(!names.has(name), "conflicting source units");
    names.add(name);
    sources[name] = sha(readFileSync(file));
    copyFileSync(file, join(temp, name));
  }
  const compiler = (...args) => execFileSync("blood", ["--frozen", ...args], { cwd: temp, encoding: "utf8" });
  const compilerVersion = "blood 0.0.30 (#76630ce8, store vintage #0a10e4f8)";
  if (mode !== "--check") {
    assert.equal(compiler("--version").trim(), compilerVersion);
    compiler("check", "--offline");
    compiler("lint");
    compiler("build","aimp","--offline","--emit","cdylib","--release","--target","wasm32-unknown-unknown","-o",join(temp,"bridge.wasm"));
  }
  const binary = readFileSync(mode === "--check" ? target : join(temp,"bridge.wasm"));
  const lock = { compilerVersion, sources, sha256: sha(binary) };
  if (mode !== "--build") {
    assert.deepEqual(JSON.parse(readFileSync(lockfile,"utf8")), lock, "stale Blood engine");
    assert.equal(sha(readFileSync(target)), lock.sha256);
  }
  const mod = new WebAssembly.Module(binary);
  assert.deepEqual(WebAssembly.Module.imports(mod), []);
  const wasm = new WebAssembly.Instance(mod).exports;
  wasm.__wasm_call_ctors?.();
  assert.equal(wasm.aimp_abi(), 1);
  assert.equal(typeof wasm.aimp_plan, "function");
  if (mode === "--build") {
    writeFileSync(target,binary);
    writeFileSync(lockfile,JSON.stringify(lock,null,2)+"\n");
  }
  if (mode === "--native") {
    assert(process.argv[3], "pass an output directory");
    const dir = resolve(process.argv[3]);
    compiler("build","aimp","--offline","--emit","staticlib","--release",
      "--emit-header",join(dir,"aimp.h"),"-o",join(dir,"libaimp.a"));
  }
  console.log("Validated Blood bridge", lock.sha256);
} finally {
  rmSync(temp, {recursive:true, force:true});
}
