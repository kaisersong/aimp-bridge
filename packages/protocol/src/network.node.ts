// Source workspaces need every surface for local tests. Production
// resolves either network.client.ts or network.worker.ts, never this file.
import {load,networkModule as bridge} from "./network.client.ts";
import lock from "../blood/network.lock.json" with {type:"json"};
import bytes from "../blood/network.bytes.json" with {type:"json"};
import tools from "../blood/catalog.bytes.json" with {type:"json"};
import catalog from "../blood/catalog.lock.json" with {type:"json"};
import client from "../blood/client.lock.json" with {type:"json"};

import {signatures as relayCalls} from "./network-abi.generated.ts";
import {signatures as clientCalls} from "./client-abi.generated.ts";
import {signatures as catalogCalls} from "./catalog-abi.generated.ts";

export const signatures=Object.freeze({...relayCalls,...clientCalls,...catalogCalls});
const remote=new Set(lock.exports);
const local=new Set(client.exports);
const development=new Set(catalog.exports);
let worker:WebAssembly.Module|undefined,build:WebAssembly.Module|undefined;

// Each operation resolves statically. No catch or fallback to another ABI.
export function networkModule(operation?:string):WebAssembly.Module {
  const symbol="aimp_"+(operation??"abi");
  if(remote.has(symbol))return worker??=load(bytes,lock.sha256);
  if(local.has(symbol))return bridge(operation);
  if(development.has(symbol))return build??=load(tools,catalog.sha256);
  throw Error("blood_missing_export");
}
