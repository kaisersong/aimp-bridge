import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { parseArgs } from "node:util";
import { BridgeStore } from "./store.ts";
import { fileError, prepareFileTicket } from "./file-mcp.ts";
import { isPolicy } from "./file-route.ts";
import { selfIdentity } from "./file-identity.ts";
import { createFileCard, readFileCard, sendFiles, serveFiles, fileStatus, fetchFile, type FileContext } from "./file-transfer.ts";

const usage = `aimp-bridge files
  identity --out public.json
  card --from public.json --cert tls.crt --port 47531 --out receive.json --policy auto
  serve --card receive.json --key tls.key [--only local|lan|tailscale]
  preflight|send --card receive.json [--card other.json] --file PATH --policy auto [--cloud PATH|-]
  prepare --card receive.json [--card other.json] --file PATH --policy auto [--cloud PATH]
  prepare-fetch --card receive.json --key tls.key --id ID
  fetch --card receive.json --key tls.key --id ID
  status --id ID [--cloud PATH|-]
  [--data-dir DIR] [--state-dir DIR] [--json]
  auto | private-only | lan-only | cloud-only | disabled
MCP 入口请另运行 aimp-bridge mcp --files [--data-dir DIR]。
发送需明确选择策略。auto 和 cloud-only 允许在 R2 暂存。预检不上传文件。`;

const allowed = new Map([
  ["identity", ["out"]],
  ["card", ["from", "cert", "port", "policy", "out"]],
  ["serve", ["card", "key", "only", "policy"]],
  ["preflight", ["card", "file", "policy", "cloud"]],
  ["prepare", ["card", "file", "policy", "cloud"]],
  ["prepare-fetch", ["card", "key", "id", "policy"]],
  ["send", ["card", "file", "policy", "cloud"]],
  ["fetch", ["card", "key", "id", "policy"]],
  ["status", ["id", "cloud", "policy"]],
]);

const print = (value:unknown) => console.log(JSON.stringify(value));
export async function fileCli(args:string[]) {
  if (!args.length || ["help","--help"].includes(args[0]!)) {console.log(usage);return;}
  try {
    const {values:v,positionals,tokens} = parseArgs({args,allowPositionals:true,tokens:true, options:{
      "data-dir":{type:"string"},"state-dir":{type:"string"},policy:{type:"string"},
      card:{type:"string",multiple:true},file:{type:"string"},port:{type:"string"},cert:{type:"string"},
      key:{type:"string"},id:{type:"string"},out:{type:"string"},from:{type:"string"},only:{type:"string"},
      cloud:{type:"string"},json:{type:"boolean"},
    }});
    const cmd = positionals[0];
    const flags = tokens.flatMap(t=>t.kind==="option" && t.name!=="card" ? [t.name] : []);
    const accepted = allowed.get(cmd ?? "");
    if (!accepted || new Set(flags).size !== flags.length || positionals.length !== 1 ||
        Object.keys(v).some(name => !["data-dir", "state-dir", "json", ...accepted].includes(name))) {
      throw Error("usage");
    }
    const store = new BridgeStore(v["data-dir"],{create:false});
    const policy = v.policy ?? (cmd==="card" || cmd==="prepare" || cmd==="send" || cmd==="preflight" ? "" : "auto");
    if (!isPolicy(policy)) throw Error("usage");
    const ctx:FileContext = {store,policy,dir:v["state-dir"] ?? join(store.dataDir,"files")};
    if (cmd === "prepare" && v.cloud === "-") throw Error("usage");
    const cards = (v.card??[]).map(readFileCard);
    if (v.cloud && ["preflight","send","status"].includes(cmd!)) {
      ctx.cloud = JSON.parse(readFileSync(v.cloud==="-" ? 0 : v.cloud,"utf8"));
    }
    if (cmd==="identity" && v.out) {
      const identity = selfIdentity(store);
      writeFileSync(v.out,JSON.stringify(identity),{flag:"wx",mode:0o600});
      return print({address:identity.address,status:"exported"});
    }
    if (cmd==="card" && v.from && v.cert && v.out) {
      const card = await createFileCard(store,JSON.parse(readFileSync(v.from,"utf8")),
        readFileSync(v.cert,"utf8"),Number(v.port??47531),policy);
      writeFileSync(v.out,JSON.stringify(card),{flag:"wx",mode:0o600});
      const c = card.value;
      return print({from:c.sender.address,to:c.receiver.address,status:"paired",policy,lan:c.lan.length,tailscale:c.tailscale.length,expires:c.expires});
    }
    if (cmd === "prepare" && cards.length && v.file) {
      return print(await prepareFileTicket(ctx, {action:"send", cards, file:v.file, cloud:v.cloud}));
    }
    if (cmd === "prepare-fetch" && cards.length === 1 && v.key && v.id) {
      return print(await prepareFileTicket(ctx, {action:"fetch", card:cards[0]!, key:v.key, id:v.id}));
    }
    if ((cmd==="send"||cmd==="preflight") && cards.length && v.file) {
      const batch = await sendFiles(ctx,cards,v.file,cmd==="preflight");
      print(batch);
      if (batch.results.some(r=>!["ready","waiting","received"].includes(r.status))) process.exitCode = 2;
      return;
    }
    if (cmd==="serve" && cards.length===1 && v.key) {
      const only = v.only;
      if (only!==undefined && only!=="local" && only!=="lan" && only!=="tailscale") throw Error("usage");
      const servers = await serveFiles(ctx,cards[0]!,readFileSync(v.key,"utf8"),only);
      const close = () => {for (const server of servers) server.close();};
      process.once("SIGINT",close);
      process.once("SIGTERM",close);
      setTimeout(close,Math.min(86400_000,cards[0]!.value.expires-Date.now())).unref();
      return print({status:"listening",only:only??"all",listeners:servers.length,from:cards[0]!.value.sender.address});
    }
    if (cmd==="fetch" && cards.length===1 && v.key && v.id) {
      const result = await fetchFile(ctx,cards[0]!,readFileSync(v.key,"utf8"),v.id);
      print(result);
      if(result.status!=="received") process.exitCode=2;
      return;
    }
    if (cmd==="status" && v.id) {
      const result = await fileStatus(ctx, v.id);
      print(result);
      if (result.status !== "received") process.exitCode = 2;
      return;
    }
    throw Error("usage");
  } catch (e) {
    print(e instanceof Error && e.message === "usage" ? {status:"blocked", reason:"usage", message:usage} : fileError(e));
    process.exitCode=2;
  }
}
