import { build } from "esbuild";
import assert from "node:assert/strict";
import { gzipSync } from "node:zlib";
import { readFileSync, chmodSync, mkdirSync, rmSync } from "node:fs";
import { resolve } from "node:path";

const distDir = resolve(process.cwd(), "dist");
rmSync(distDir, { recursive: true, force: true });
mkdirSync(distDir, { recursive: true });

const common = {
  bundle: true,
  platform: "node",
  format: "esm",
  target: "node20",
  external: ["ws"],
  sourcemap: true,
  conditions:["aimp-bridge","module"],
  metafile:true,
  // Only the two checked-in Bridge modules. Compression is for distribution,
  // and the adapter always verifies the original digest before compilation.
  plugins:[{
    name:"embed-blood",
    setup(builder){
      builder.onEnd(result=>{
        if(result.errors.length)return;
        const files=Object.keys(result.metafile.inputs);
        const modules=files.filter(file=>file.endsWith(".bytes.json")).map(file=>file.split(/[\\/]/).pop()).sort();
        assert.deepEqual(modules,["client.bytes.json","local.bytes.json"],"unexpected Bridge modules");
        assert(!files.some(file=>/network\.(?:worker|node)\.ts$|\.wasm$/.test(file)),"wrong platform adapter");
      });
      builder.onLoad({filter:/[\\/]blood[\\/](client|local)\.bytes\.json$/},({path})=>{
        const data=Buffer.from(JSON.parse(readFileSync(path,"utf8")),"base64");
        const packed=gzipSync(data,{level:9});
        return {contents:JSON.stringify("gzip:"+packed.toString("base64")),loader:"json"};
      });
    }
  }],
  logLevel: "info",
};

await build({
  ...common,
  // SDK consumers opt into JS. All SDK dependencies are included so installing
  // the CLI never resolves JS packages, optional binary extensions or scripts.
  define: {__AIMP_SDK__:"true", "process.env.WS_NO_BUFFER_UTIL":'"1"', "process.env.WS_NO_UTF_8_VALIDATE":'"1"'},
  external: [],
  minifySyntax:true,
  banner:{js:'import {createRequire as __sdkRequire} from "node:module"; const require=__sdkRequire(import.meta.url);'},
  entryPoints: ["src/index.ts"],
  outfile: "dist/index.js",
});

await build({
  ...common,
  // Reference CLI for compatibility tests only. Excluded from npm and native archives.
  define: {__AIMP_SDK__:"false"},
  entryPoints: ["src/cli.ts"],
  outfile: "dist/cli.js",
});

chmodSync(resolve(distDir, "cli.js"), 0o755);
