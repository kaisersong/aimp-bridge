/// <reference path="./wasm.d.ts" />
// Wrangler passes a precompiled WebAssembly.Module to workerd. Never call
// compile(), new Module(bytes), fetch(), or eval() in the production isolate.
import core from "../blood/network.wasm";
export function networkModule(_operation?:string): WebAssembly.Module { return core; }

export {signatures} from "./network-abi.generated.ts";
