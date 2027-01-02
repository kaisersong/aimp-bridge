import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { mkdtempSync, rmSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { computeApprovalObjectHash, type ApprovalObject } from "@aimp-relay/protocol";
import { consumeApprovalCard, draftApprovalCard } from "../src/approval-engine.ts";
import { BridgeStore } from "../src/store.ts";

const human = { isInteractiveTty:true, confirmedByHuman:true };
const input = (): ApprovalObject => ({
  schema_version:"aimp.approval-object@1", task_ref:"task_local", action_type:"read",
  target:["sample.txt"], amount:"none", irreversibility:"reversible",
  artifacts:[], payload:{purpose:"summary"}, constraints:{},
});
let store:BridgeStore;
const draft = () => draftApprovalCard(store,{approvalObject:input()});
beforeEach(()=>{store=new BridgeStore(mkdtempSync(join(tmpdir(),"aimp-approval-")));});
afterEach(()=>rmSync(store.dataDir,{recursive:true,force:true}));

describe("single-use approval transition",()=>{
  it("consumes once when multiple instances verify the same card in parallel",async()=>{
    const card=await draft();
    const results=await Promise.allSettled(Array.from({length:8},()=>
      consumeApprovalCard(new BridgeStore(store.dataDir),card.id,human)));
    expect(results.filter(r=>r.status==="fulfilled")).toHaveLength(1);
    expect(store.loadApprovals()).toMatchObject([{status:"approved"}]);
  });

  it("preserves unrelated writes during async verification",async()=>{
    const a=await draft(), b=await draft();
    await Promise.all([a,b].map(c=>consumeApprovalCard(store,c.id,human)));
    expect(store.loadApprovals().map(c=>c.status)).toEqual(["approved","approved"]);
  });

  it("binds confirmation to the card actually displayed even if its replacement has a valid hash",async()=>{
    const displayedCard=await draft();
    const replacement=input();
    replacement.target=["other.txt"];
    store.saveApprovals([{...displayedCard,approvalObject:replacement,objectHash:await computeApprovalObjectHash(replacement)}]);
    const opts={...human,displayedCard};
    await expect(consumeApprovalCard(store,displayedCard.id,opts)).rejects.toThrow(/changed/);
    expect(store.loadApprovals()[0]!.status).toBe("pending");
  });

  it("fails closed if the record changed during verification",async()=>{
    const card=await draft();
    const pending=consumeApprovalCard(store,card.id,human);
    store.saveApprovals([{...card,status:"denied"}]);
    await expect(pending).rejects.toThrow();
    expect(store.loadApprovals()[0]!.status).toBe("denied");
  });

  it("rejects ambiguous IDs, stale consumption markers and missing or invalid timestamps",async()=>{
    const card=await draft();
    for(const cards of [[card,card],[{...card,consumedAt:card.createdAt}],[{...card,expiresAt:"bad"}],
        [{...card,createdAt:""}]]) {
      store.saveApprovals(cards);
      await expect(consumeApprovalCard(store,card.id,human)).rejects.toThrow();
      expect(store.loadApprovals()).toEqual(cards);
    }
  });

  it("checks a half-open validity window including at commit time",async()=>{
    const card=await draft();
    for(const nowMs of [NaN,Infinity,Date.parse(card.createdAt)-1,Date.parse(card.expiresAt)]) {
      await expect(consumeApprovalCard(store,card.id,{...human,nowMs})).rejects.toThrow();
    }
    expect((await consumeApprovalCard(store,card.id,{...human,nowMs:Date.parse(card.createdAt)})).ok).toBe(true);
  });

  it("snapshots inputs before any asynchronous hashing",async()=>{
    const obj=input();
    const start=draftApprovalCard(store,{approvalObject:obj});
    obj.target[0]="other.txt";
    const result=await start;
    expect(result.approvalObject).toEqual(input());
    expect(result.objectHash).toBe(await computeApprovalObjectHash(result.approvalObject));
  });
  it("never treats an invalid digest or a truthy non-boolean as approval",async()=>{
    const card=await draft();
    await expect(consumeApprovalCard(store,card.id,{...human,
      confirmedByHuman:"yes" as unknown as boolean})).rejects.toThrow(/not confirmed/);
    store.saveApprovals([{...card,objectHash:"0".repeat(64)}]);
    await expect(consumeApprovalCard(store,card.id,human)).rejects.toThrow(/mismatch/);
    expect(store.loadApprovals()[0]!.status).toBe("pending");
  });

  it("leaves an existing staging file and the original pending card intact",async()=>{
    const card=await draft();
    const file=join(store.dataDir,"approvals.json.writing");
    writeFileSync(file,"another writer",{flag:"wx",mode:0o600});
    await expect(consumeApprovalCard(store,card.id,human)).rejects.toMatchObject({code:"EEXIST"});
    expect(readFileSync(file,"utf8")).toBe("another writer");
    expect(store.loadApprovals()).toEqual([card]);
  });
});

it("cannot use duplicate approval state and leaves malformed evidence untouched",async()=>{
  const card=await draft();
  const file=join(store.dataDir,"approvals.json");
  const ambiguous=JSON.stringify([card]).replace('"status":"pending"','"sta\\u0074us":"denied","status":"pending"');
  writeFileSync(file,ambiguous);
  await expect(consumeApprovalCard(store,card.id,human)).rejects.toThrow("invalid_approval_record");
  expect(readFileSync(file,"utf8")).toBe(ambiguous);
});
it("rejects invalid lifetimes before placing an unusable approval in the journal",async()=>{
  for(const ttlSeconds of [0,-1,1.5e-4,NaN,Infinity,Number.MAX_SAFE_INTEGER,"1" as never]){
    await expect(draftApprovalCard(store,{approvalObject:input(),ttlSeconds})).rejects.toThrow("invalid_approval_lifetime");
    expect(store.loadApprovals()).toEqual([]);
  }
  const card=await draftApprovalCard(store,{approvalObject:input(),ttlSeconds:0.125});
  expect(Date.parse(card.expiresAt)-Date.parse(card.createdAt)).toBe(125);
});

it("keeps duplicate checks effective beyond a MiB without rejecting a growing journal",async()=>{
  const a=await draft();
  const data="nested comma , ] } \\\" ".repeat(14500);
  const old=Array.from({length:4},(_,i)=>({...a,id:"archive-"+i,triggerSource:{summary:data}}));
  store.saveApprovals([...old,a]);
  const file=join(store.dataDir,"approvals.json");
  expect(readFileSync(file).length).toBeGreaterThan(1024*1024);
  expect((await consumeApprovalCard(store,a.id,human)).ok).toBe(true);
  expect(store.loadApprovals().slice(0,-1)).toEqual(old);
  const ambiguous=JSON.stringify([...old,a]).replace('"id":"'+a.id+'"','"id":"other","id":"'+a.id+'"');
  writeFileSync(file,ambiguous);
  expect(()=>store.loadApprovals()).toThrow("invalid_approval_record");
});
