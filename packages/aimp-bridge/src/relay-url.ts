import {bloodNumber} from "@aimp-relay/protocol";

export const DEFAULT_RELAY_URL = "https://relay.aimp.space";

// Preserve the existing CLI precedence and avoid copying private URLs into Wasm.
export function resolveRelayUrl(flagValue?:string,savedUrl?:string,env=process.env.AIMP_RELAY_URL):string{
  const sources=[flagValue?.trim(),env?.trim(),savedUrl?.trim(),DEFAULT_RELAY_URL];
  const index=bloodNumber("relay_source",Number(!!sources[0]),Number(!!sources[1]),Number(!!sources[2]));
  return sources[index]!.replace(/\/$/,"");
}
