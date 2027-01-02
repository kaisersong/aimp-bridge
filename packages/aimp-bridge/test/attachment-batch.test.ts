import {expect,it} from "vitest";
import {artifactName,initialFiles,checkPacketBatch} from "../src/attachments/runtime.ts";
import {digest,idOf,keyOf,kinds,routes,type Card,type Packet,type Proof,type Ticket} from "../src/attachments/contract.ts";

function batch(){
  const work:Ticket[]=routes.flatMap(route=>kinds.map(kind=>({route,kind,from:"k" as const,to:"a" as const})));
  const files=initialFiles();
  const packets:Packet[]=work.map((ticket,i)=>{
    const {route,kind}=ticket,card={signature:idOf(ticket)} as Card;
    files.cards[idOf(ticket)]=card;
    const meta={name:artifactName(ticket.from,kind),size:42,sha256:digest(kind)};
    (files.materials.k??={})[kind]=meta;
    const intent={type:"aimp-file/1" as const,id:(i+1).toString(16).padStart(32,"0"),version:1 as const,route,
      media:kind==="png"?"image/png":"application/octet-stream",...meta,card:digest(card),expires:200};
    return {intent,path:route==="tailscale"?"direct":null,...(route==="r2"?{messageId:"msg_123_m"+i}:{})};
  });
  const accept=()=>checkPacketBatch(work,packets,files,100);
  return {work,files,packets,accept};
}

it("admits a full three-route announcement and its exact replay",()=>{
  const {accept,work,files,packets}=batch();
  expect(work.length).toBe(15);
  expect(accept).not.toThrow();
  expect(()=>checkPacketBatch([],[],files,100)).not.toThrow();
  for(const [i,t] of work.entries()){
    const packet=packets[i]!;
    files.admitted[keyOf(t)]=packet.intent.id;
    files.stored[keyOf(t)]={...packet,receipt:{}} as Proof;
  }
  expect(accept).not.toThrow();
  packets[14]!.messageId="msg_456_changed";
  expect(accept).toThrow("conflicting_transfer");
});

it("rejects a bad last item before processing the first item of a batch",()=>{
  for(const mutate of [
    (p:Packet)=>{delete p.messageId},
    (p:Packet)=>{delete p.path},
    (p:Packet)=>{p.path="direct"},
    (p:Packet)=>{p.intent.expires=100},
    (p:Packet)=>{p.intent.size++},
    (p:Packet)=>{p.intent.sha256=digest("wrong")},
    (p:Packet)=>{p.intent.card=digest("replaced")},
    (p:Packet)=>{p.intent.name="资料-B.json"},
    (p:Packet)=>{p.intent.id="1".padStart(32,"0")},
    (p:Packet)=>{p.messageId="msg_123_m13"},
    (p:Packet)=>Object.assign(p,{unexpected:true})
  ]){
    const {accept,packets}=batch();
    mutate(packets[14]!);
    expect(accept).toThrow();
  }
});

it("preserves the committed order, transfer ids and exact card on resumed work",()=>{
  const {accept,work,files,packets}=batch();
  const [first,second]=work;
  files.admitted[keyOf(first!)]=packets[1]!.intent.id;
  expect(accept).toThrow("conflicting_transfer");
  files.admitted[keyOf(first!)]=packets[0]!.intent.id;
  files.admitted[keyOf(second!)]=packets[0]!.intent.id;
  expect(accept).toThrow("conflicting_transfer");
  files.admitted={};
  expect(accept).not.toThrow();
  const reversed=[...packets].reverse();
  expect(()=>checkPacketBatch(work,reversed,files,100)).toThrow();
  packets.pop();
  expect(accept).toThrow();
});
