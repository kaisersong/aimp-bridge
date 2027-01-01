import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { chmodSync, copyFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

assert(process.platform === "darwin" && process.arch === "arm64", "native target is macOS arm64");
const home = dirname(fileURLToPath(import.meta.url));
const dist = resolve(home, "../../dist");
const temp = mkdtempSync(join(tmpdir(),"aimp-native-"));
const binary = join(dist,"aimp-bridge-blood");
const sha = file => createHash("sha256").update(readFileSync(file)).digest("hex");
const fallback = join(dist,"blood-host.mjs");

try {
  const {handleMcpRequest,trackingAvailable} = await import(pathToFileURL(join(dist,"index.js")).href);
  assert(trackingAvailable, "Generate the complete catalog with Node 24+ including node:sqlite");
  const result = async (method,readOnly=false) => {
    const reply = await handleMcpRequest({jsonrpc:"2.0", id:1, method}, {}, {readOnly});
    assert(reply.result);
    return JSON.stringify(reply.result);
  };
  const init = await result("initialize");
  const version = JSON.parse(init).serverInfo.version;
  const warning = readFileSync(join(home,"../../src/preflight.ts"),"utf8").match(/^const warning = "([^"]+)";$/m)[1];
  copyFileSync(join(home,"handoff.mjs"),fallback);
  const values = {
    serverInit:init, catalog:await result("tools/list"), readCatalog:await result("tools/list",true),
    resources:await result("resources/list"), cliHash:sha(join(dist,"cli.js")), hostHash:sha(fallback), warning, version,
  };
  const config = join(temp,"Constants.swift");
  writeFileSync(config, Object.entries(values).map(([k,v]) =>
    "let " + k + " = " + JSON.stringify(v).replaceAll("\\u0000","\\0") + "\n").join(""));
  execFileSync(process.execPath,[join(home,"../build.mjs"),"--native",temp],{stdio:"inherit"});
  execFileSync("swiftc",["-O","-whole-module-optimization","-import-objc-header",join(temp,"aimp.h"),
    "Transport.swift","main.swift",config,join(temp,"libaimp.a"),"-o",join(temp,"aimp-bridge-blood")],
    {cwd:home,stdio:"inherit"});
  const file=join(temp,"aimp-bridge-blood");
  execFileSync("strip",["-x",file]);
  execFileSync("codesign",["--force","-s","-","--identifier","space.aimp.bridge.blood",file]);
  execFileSync("codesign",["--verify","--strict",file]);
  assert.equal(execFileSync(file,["--version"],{encoding:"utf8"}).trim(),version);
  copyFileSync(file,binary);
  chmodSync(binary,0o755);
  writeFileSync(join(dist,"blood-darwin-arm64.json"),JSON.stringify({version,cli:values.cliHash,
    host:values.hostHash,binary:sha(binary)},null,2)+"\n");
} finally {
  rmSync(temp,{recursive:true,force:true});
}
