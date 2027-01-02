import { bloodText } from "@aimp-relay/protocol";
import type { FriendDirectory } from "./client.ts";

type Operation = "plan" | "contacts" | "grant";

// Directory operations are linked into the Bridge guest. The native
// client compiles the same Blood definitions for its smaller C ABI.
export function projectDirectory(input: Uint8Array, operation: Operation = "plan"): unknown {
  if (!input.length || input.length > 1024 * 1024) throw Error("blood_invalid_size");
  const cap = operation === "contacts" ? Math.min(4*1024*1024,4096 + 12*input.length) : 4096;
  return JSON.parse(bloodText(operation,cap,input));
}

export function projectContacts<T>(data: FriendDirectory, self: string) {
  return projectDirectory(Buffer.from(JSON.stringify({data,self,now:Date.now(),requested:"L2"})), "contacts") as
    { own:boolean; rows:[string,0|1|2,T][] };
}

export function projectGrant(data: FriendDirectory, self: string, peer: string, proposal: boolean) {
  const frame = Buffer.from(JSON.stringify({data,self,peer,requested:"L2",now:Date.now(),kind:proposal?"proposal":"chat"}));
  const grant = projectDirectory(frame,"grant");
  return typeof grant === "string" ? grant : undefined;
}
