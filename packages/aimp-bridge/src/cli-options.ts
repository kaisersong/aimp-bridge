import {commandCatalog,commandFeatures,bloodReal,bloodNumber,bloodText} from "@aimp-relay/protocol";
import type {BridgeConfig, BridgeStore} from "./store.ts";

type Flags = Record<string,string>;
const option = (word:string) => word.split("=",1)[0]! + (word.includes("=")?"=":"");

export function parseArgs(argv:string[]) {
  const cmd = argv[0] ?? "help";
  const flags:Flags=Object.create(null);
  const positional:string[]=[];
  const words=argv.slice(1).map(word=>word.startsWith("--") ? option(word) : word ? "v" : "");
  const plan=bloodText("cli_plan",Math.max(9,words.length+1),JSON.stringify({command:cmd,words}));
  if(plan==="missing")throw Error("invalid_cli_options");
  if(plan==="duplicate") throw Error("参数不可重复");
  if(plan[0]!==":" || plan.length!==words.length+1) throw Error("invalid_cli_plan");
  for(let i=1;i<plan.length;i++){
    const arg=argv[i]!;
    switch(plan[i]){
      case "p": positional.push(arg);break;
      case "b": flags[arg.slice(2)]="true";break;
      case "k":
        if(plan[i+1]!=="v")throw Error("invalid_cli_plan");
        flags[arg.slice(2)]=argv[++i]!;
        break;
      default: throw Error("invalid_cli_plan");
    }
  }
  return {cmd,flags,positional};
}

// Values such as --token, --relay, --data-dir, --to, --thread and --body
// are opaque even during the second pass. Unknown flags are still present.
function shape(flags:Flags,fields:string[]) {
  const opts:Flags=Object.create(null);
  for (const [key,value] of Object.entries(flags)) opts[option(key)]=fields.includes(key)?value:"";
  return JSON.stringify(opts);
}

const deliveries=["invalid","direct","tracked","linked","read_only","wait"] as const;
export function messageMode(flags:Flags,count:number,waiting=false){
  return deliveries[bloodNumber("cli_message",shape(flags,["act","track-reply","wait","timeout"]),count,Number(waiting))]??"invalid";
}

const profiles=["invalid","stdio","http","desktop","files","joint"] as const;
export function mcpProfile(flags:Flags,count:number) {
  const code=bloodNumber("cli_transport",shape(flags,["desktop","files","read-only","transport"]),count);
  const mode=profiles[code];
  if(mode && mode!=="invalid") return mode;
  throw Error([
    "--read-only 不接受取值",
    "mcp --desktop workbuddy|grokbot|lingeebuild [--data-dir DIR] requires local stdio",
    "mcp --files [--data-dir DIR] requires local stdio and the enrolled Relay",
    "mcp --joint ID [--data-dir DIR] requires local stdio and the enrolled Relay",
    "Use --joint ID",
  ][code-6]??"invalid_mcp_transport");
}

const commandDiagnostics:Record<number,string>={
  "5": "Usage: aimp-bridge owner-register --handle <handle> --email <email> [--invite-code <code>] [--relay <url>]",
  "6": "Usage: aimp-bridge owner-approve <user_code> [--fingerprint <SHA256:...>] [--handle <h>] [--token <t>] [--relay <url>]",
  "7": "Usage: aimp-bridge friend-accept <token> [--share <agent>]... [--relay <url>]",
  "8": "Usage: aimp-bridge friend-confirm <friend-handle-or-address> [--share <agent>]... [--relay <url>]",
  "9": "Usage: aimp-bridge approve <approval-id>",
  "10": "Usage: aimp-bridge draft-approval --json '<9-field ApprovalObject JSON>'",
  "3": "invalid_native_path_options",
  "4": "invalid_permission_parameters"
};

const local=new Set<string>(commandCatalog.local);
const profile=new Set<string>(commandCatalog.profile);

export function enterBridge(argv:string[]) {
  const name=argv[0]??"help";
  const early=Object.hasOwn(commandCatalog.early,name)
    ? commandCatalog.early[name as keyof typeof commandCatalog.early] : undefined;
  if(early)return {early} as const;
  if(!local.has(name) && !profile.has(name))return {early:"help"} as const;
  const {cmd,flags,positional}=parseArgs(argv);
  const plan=commandOptions(cmd,flags,positional.length);
  if(plan!==1 && plan!==2)throw Error(commandDiagnostics[plan]??"invalid_cli_options");
  return {cmd,flags,positional,plan,local:local.has(name)} as const;
}

export function commandOptions(cmd:string,flags:Flags,count:number){
  return bloodNumber("command_options",cmd,shape(flags,["confirm-stdin","force","json","timeout","rules-only"].filter(
    key=>key!=="json" || cmd==="native-path")),count);
}

export function capabilities(tracking:boolean,apple:boolean) {
  return commandFeatures[Number(tracking)]![Number(apple)]!;
}

export function promptMode(action:string,terminal:boolean,stdin=false,expected=false) {
  return bloodNumber("prompt_mode",action,Number(terminal),Number(stdin),Number(expected));
}

export function activeEnrollment(store:BridgeStore,cfg:BridgeConfig) {
  const fp=store.requireKeyPair().keyFingerprint;
  const {address,deviceId,handle,relayUrl}=cfg;
  return (current=store.requireConfig(),key=store.requireKeyPair().keyFingerprint)=>
    bloodNumber("command_current",Number(current.address===address),Number(current.deviceId===deviceId),
      Number(current.handle===handle),Number(current.relayUrl===relayUrl),Number(key===fp))===1;
}

export function pollAction(elapsedMs:number,timeoutMs:number,expiresSec:number,intervalSec:number,lastMs:number) {
  return bloodNumber("login_poll",bloodReal(elapsedMs),bloodReal(timeoutMs),
    bloodReal(expiresSec*1000),bloodReal(intervalSec*1000),bloodReal(lastMs));
}
