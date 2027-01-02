import {fileConfiguration,readPrivate} from "./file-input.ts";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { parseArgs } from "node:util";
import { BridgeStore } from "./store.ts";
import { fileError, prepareFileTicket } from "./file-mcp.ts";
import {fileProfile,bloodNumber,bloodText,wireId} from "@aimp-relay/protocol";
import type { Policy } from "./file-route.ts";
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

type FileCommand = {
  action: "identity"|"card"|"serve"|"preflight"|"prepare"|"prepare-fetch"|"send"|"fetch"|"status";
  policy: Policy;
  port: number;
  only?: "local"|"lan"|"tailscale";
  loadCloud: boolean;
};

function describeFlag(key:string,value:unknown){
  if(key==="id")return wireId("nonce",value)?"+":"";
  if(key==="port"||key==="policy"||key==="only")return typeof value==="string"&&value.length<=32?value:"";
  if(key==="cloud"&&value==="-")return "-";
  return (Array.isArray(value)?value.every(Boolean):!!value)?"+":"";
}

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
    const flags = tokens.flatMap(t=>t.kind==="option" && t.name!=="card" ? [t.name] : []);
    const facts=Object.fromEntries(Object.entries(v).map(([name,value])=>[name,describeFlag(name,value)]));
    const name=positionals[0]??"";
    const plan=JSON.parse(bloodText("file_command",192,name.length<=24?name:"",JSON.stringify(facts),
      positionals.length,Number(new Set(flags).size!==flags.length),v.card?.length??0)) as FileCommand;
    if(!plan.action)throw Error("usage");
    const {action:cmd,policy,only}=plan;
    const store = new BridgeStore(v["data-dir"],{create:false});
    const ctx:FileContext = {store,policy,dir:v["state-dir"] ?? join(store.dataDir,"files")};
    const cards = (v.card??[]).map(readFileCard);
    if (plan.loadCloud) {
      ctx.cloud = fileConfiguration(readPrivate(v.cloud==="-" ? 0 : v.cloud!));
    }
    if (cmd==="identity") {
      const identity = selfIdentity(store);
      writeFileSync(v.out!,JSON.stringify(identity),{flag:"wx",mode:0o600});
      return print({address:identity.address,status:"exported"});
    }
    if (cmd==="card") {
      const card = await createFileCard(store,fileConfiguration(readPrivate(v.from!)),
        readPrivate(v.cert!),plan.port,policy);
      writeFileSync(v.out!,JSON.stringify(card),{flag:"wx",mode:0o600});
      const c = card.value;
      return print({from:c.sender.address,to:c.receiver.address,status:"paired",policy,lan:c.lan.length,tailscale:c.tailscale.length,expires:c.expires});
    }
    if (cmd === "prepare") {
      return print(await prepareFileTicket(ctx, {action:"send", cards, file:v.file!, cloud:v.cloud}));
    }
    if (cmd === "prepare-fetch") {
      return print(await prepareFileTicket(ctx, {action:"fetch", card:cards[0]!, key:v.key!, id:v.id!}));
    }
    if (cmd==="send"||cmd==="preflight") {
      const batch = await sendFiles(ctx,cards,v.file!,cmd==="preflight");
      print(batch);
      if (batch.results.some(r=>bloodNumber("file_exit",cmd,r.status)!==0)) process.exitCode = 2;
      return;
    }
    if (cmd==="serve") {
      const servers = await serveFiles(ctx,cards[0]!,readPrivate(v.key!),only);
      const close = () => {for (const server of servers) server.close();};
      process.once("SIGINT",close);
      process.once("SIGTERM",close);
      setTimeout(close,Math.min(fileProfile.cardLifetime,cards[0]!.value.expires-Date.now())).unref();
      return print({status:"listening",only:only??"all",listeners:servers.length,from:cards[0]!.value.sender.address});
    }
    if (cmd==="fetch" || cmd==="status") {
      const result = cmd==="fetch"
        ? await fetchFile(ctx,cards[0]!,readPrivate(v.key!),v.id!)
        : await fileStatus(ctx, v.id!);
      print(result);
      if (bloodNumber("file_exit",cmd,result.status)!==0) process.exitCode=2;
      return;
    }
    throw Error("usage");
  } catch (e) {
    print(e instanceof Error && e.message === "usage" ? {status:"blocked", reason:"usage", message:usage} : fileError(e));
    process.exitCode=2;
  }
}
