import {fieldList} from "@aimp-relay/protocol";
import {canonicalize,fileSigningBytes,signedPrefixes,bloodText,bloodNumber,bloodReal,wireId} from "@aimp-relay/protocol";
import {check} from "./fault.js";
import {inspect} from "./local.js";
// Portable host contract for a bounded, explicitly consented attachment exchange.
// Content and model output are never instructions to the transport.
import { createHash, createPublicKey, verify } from "node:crypto";

export const slots = ["k", "a", "b"] as const;
export type Slot = typeof slots[number];
export const routes = ["lan", "tailscale", "r2"] as const;
export type Route = typeof routes[number];
export const kinds = ["csv","png","txt","md","json"] as const;
export type Kind = typeof kinds[number];
export type Policy = "lan-only" | "private-only" | "cloud-only";
export const policy = (route:Route):Policy => bloodText("attach_policy",16,route) as Policy;
export type Peer = {address:string; deviceId:string; publicKeyB64:string};
export type Peers = Record<Slot,Peer>;
export type Routing = "auto"|"verify";
export type Grid = {mode?:Routing;id:string; start:number; until:number; routes:Route[]; lan:"peers"|"all"; inputs:Kind[]; peers:Peers};
export type Edge = {from:Slot;to:Slot;route:Route};
export type Ticket = Edge & {kind:Kind};
export const idOf = (e:Edge) => e.from+"-"+e.to+"-"+e.route;
export const keyOf = (t:Ticket) => idOf(t)+"-"+t.kind;
export const scopeOf = (g:Grid) => g.id;
export const maxBytes = 1024*1024;
export const lifetime = 45*60_000;
export type Signed<T> = {value:T;signature:string};
export type Card = Signed<{type:"aimp-file-card/1";sender:Peer;receiver:Peer;cert:string;port:number;
  lan:string[];tailscale:string[];expires:number;policy:Policy}>;
export type Lease = {put:string;get:string;ackPut:string;ackGet:string};
export type Config = {kind:"s3";account:string;bucket:string;accessKeyId:string;secretAccessKey:string};
export type Intent = {type:"aimp-file/1";id:string;version:1;card:string;route:Route;name:string;
  sha256:string;size:number;media:string;expires:number};
export type Receipt = Signed<{type:"stored";id:string;digest:string;saved:number}>;
export type Packet = {intent:Intent;path?:string|null;messageId?:string};
export type Proof = Packet & {receipt:Receipt};
export type Row = Ticket & {id:string;name:string;size:number;sha256:string;path?:string|null;status:"sent"|"stored"|"received";
  messageId?:string;saved?:number};
export type Review = {from:Slot;by:Slot;ids:string[];analysis:string;digests:Partial<Record<Kind,string>>};
export type Turn = (purpose:"author"|"analyze"|"summary",input:string,until:number)=>Promise<string>;
export const prefix=signedPrefixes.attachment;
export const hex32 = (s:unknown):s is string => wireId("nonce",s);
export const hex64 = (s:unknown):s is string => wireId("challenge",s);
export const hash = (s:string|Buffer)=>createHash("sha256").update(s).digest("hex");
export const keys = (v:unknown,ks:string)=>fieldList(v)===ks;
export const canonical = canonicalize;
export const digest=(v:unknown)=>hash(canonical(v));
export {check,Rejected} from "./fault.js";
export function safeText(s:unknown,max:number):s is string{
  return typeof s==="string"&&s.length<=max&&inspect(s,max).status===0;
}
export function validateGrid(g:Grid,peers:Peers,now=Date.now()){
  const keyBytes=slots.map(s=>peers?.[s]?.publicKeyB64);
  const valid=keyBytes.every(value=>typeof value==="string" && Buffer.from(value,"base64").length===32 &&
    Buffer.from(value,"base64").toString("base64")===value);
  check(g && peers && valid && bloodNumber("attach_grid",JSON.stringify(g),
    Number(!!g.peers&&digest(g.peers)===digest(peers)),Number(valid),bloodReal(now))===1);
}
// A user-provided file goes to the two named analysts, who return only their
// analysis. No fabricated extra material or third-party forwarding is needed.
export function formats(g:Grid,from:Slot):Kind[]{
  const plan=bloodNumber("attach_formats",slots.indexOf(from),g.inputs.length);
  return plan===1?g.inputs:plan===2?["csv","png"]:[];
}
// The signed invitation is immutable. Only a separate agreed schedule can narrow it.
export type Schedule=Grid & {paths?:Edge[]};
// Bit positions only encode the public ABI. The guest decides which
// directions and transports are eligible for each signed invitation.
export const routeMask=(list:Route[])=>routes.reduce((mask,r,i)=>list.includes(r)?mask|(1<<i):mask,0);
export const pathBit=(e:Edge)=>1<<(routes.indexOf(e.route)*9+slots.indexOf(e.from)*3+slots.indexOf(e.to));
export const permittedEdges=(g:Grid)=>bloodNumber("attach_edges",routeMask(g.routes),Number(g.lan==="peers"),Number(!!g.inputs.length));

export function edges(g:Schedule):Edge[]{
  if(g.paths)return g.paths;
  const mask=permittedEdges(g);
  const paths:Edge[]=[];
  for(const route of g.routes)for(const from of slots)for(const to of slots){
    const e={from,to,route};
    if(mask & pathBit(e))paths.push(e);
  }
  return paths;
}
export function tickets(g:Schedule){
  return edges(g).flatMap(edge=>formats(g,edge.from).map(kind=>({...edge,kind})));
}
export function signedBy(signer:Peer,rec:Signed<unknown>){
  check(keys(rec,"signature,value")&&typeof rec.signature==="string"&&rec.signature.length===88);
  const key=createPublicKey({format:"jwk",key:{kty:"OKP",crv:"Ed25519",x:Buffer.from(signer.publicKeyB64,"base64").toString("base64url")}});
  check(verify(null,fileSigningBytes(signer,rec.value),key,Buffer.from(rec.signature,"base64")),"bad_signature");
}
export function validateCard(card:Card,e:Edge,g:Grid,cert:string){
  signedBy(g.peers[e.to],card);
  const c=card.value;
  const bound=c && c.sender && c.receiver && digest(c.sender)===digest(g.peers[e.from]) &&
    digest(c.receiver)===digest(g.peers[e.to]) && c.cert===cert;
  check(bound && bloodNumber("attach_card",JSON.stringify(c),e.route,Number(!!bound),BigInt(g.until))===1,"invalid_card");
}
export function validPacket(g:Grid,t:Ticket,p:Packet,card?:Card){
  const i=p.intent;
  check(i && bloodNumber("attach_manifest",JSON.stringify({intent:i,path:p.path,messageId:p.messageId}),t.route,t.kind,
    Number(!card||i.card===digest(card)),BigInt(g.start))===1,"invalid_manifest");
}
export function verifyProof(g:Grid,t:Ticket,p:Proof,card?:Card){
  validPacket(g,t,p,card);
  signedBy(g.peers[t.to],p.receipt);
  const r=p.receipt.value;
  check(r && bloodNumber("attach_proof",JSON.stringify(r),p.intent.id,digest(p.intent),
    BigInt(g.start),BigInt(p.intent.expires),BigInt(g.until))===1,"invalid_receipt");
}
