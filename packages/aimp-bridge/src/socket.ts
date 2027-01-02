import { createRequire } from "node:module";
import type WebSocket from "ws";

// connectWs is synchronous. Use the package's Node entry point on first
// connection and retain the standard module cache for later reconnects.
const load=createRequire(import.meta.url);
declare const __AIMP_SDK__: boolean;
export function socketConstructor(): typeof WebSocket {
  if (typeof __AIMP_SDK__!=="undefined" && __AIMP_SDK__) return require("ws");
  return load("ws");
}
