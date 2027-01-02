import {expect,it} from "vitest";
import {mkdtempSync,rmSync} from "node:fs";
import {join} from "node:path";
import {tmpdir} from "node:os";
import {bloodNumber,bloodReal} from "@aimp-relay/protocol";
import {artifactName,checkMaterials} from "../src/attachments/runtime.ts";
import {certificate,confirmKeys} from "../src/attachments/wire.ts";
import {kinds,slots,type Kind,type Slot} from "../src/attachments/contract.ts";

it("one definition generates outbound names and verifies every material on ingress",()=>{
  const files=(from:Slot,list:Kind[])=>Object.fromEntries(list.map(kind=>[kind,{
    name:artifactName(from,kind),size:1,sha256:"a".repeat(64)
  }]));
  for(const slot of slots){
    const every=files(slot,[...kinds]);
    expect(()=>checkMaterials(slot,[...kinds],every)).not.toThrow();
    expect(()=>checkMaterials(slot,[],{})).not.toThrow();
    expect(()=>checkMaterials(slot,[],every)).toThrow();
    expect(()=>checkMaterials(slot,["png","png"],{png:every.png})).toThrow();
    for(const kind of kinds)expect(every[kind]?.name).toBe("资料-"+slot.toUpperCase()+"."+kind);
  }
  const png=files("k",["png"]).png!;
  expect(()=>checkMaterials("k",["png"],{png:{...png,size:1048576}})).not.toThrow();
  for(const change of [{size:0},{size:1.5},{size:1_048_577},{size:-1},{size:"1"},{name:"资料-A.png"},
    {name:"../资料-K.png"},{name:"资料-K.csv"},{sha256:"A".repeat(64)},{sha256:"f"},{extra:0}]){
    expect(()=>checkMaterials("k",["png"],{png:{...png,...change}})).toThrow();
  }
  for(const label of ["","tmp","a/b","A","k\u0000"])expect(()=>artifactName(label as Slot,"csv")).toThrow();
  for(const format of ["","PNG","csv,png","txt/../../x"])expect(()=>artifactName("a",format as Kind)).toThrow();
});

it("negotiation requires three distinct public keys and exact pinned identities",async()=>{
  const root=mkdtempSync(join(tmpdir(),"aimp-key-test-"));
  try{
    const until=Date.now()+300000;
    const [k,a,b]=await Promise.all(slots.map(s=>certificate(join(root,s),until)));
    const group={k:k!,a:a!,b:b!};
    for(const me of slots){
      const verify=(values:typeof group)=>confirmKeys(values,me,group,until);
      expect(()=>verify(group)).not.toThrow();
      expect(()=>verify({...group,[me]:group[me]+"\n"})).toThrow();
      expect(()=>verify({...group,k:a!,a:k!})).toThrow();
      expect(()=>verify({...group,b:k!+"\n"})).toThrow();
      expect(()=>verify({...group,b:k!.replace(/\n/g,"\r\n")})).toThrow();
      expect(()=>verify({...group,extra:b} as typeof group)).toThrow();
    }
  } finally {rmSync(root,{recursive:true,force:true})}
},40000);

it("a different PEM representation cannot give a second member the same key",()=>{
  const plan={k:"1".repeat(64),a:"2".repeat(64),b:"3".repeat(64)};
  const allowed=(member:string,change={},self=1,owner=1,shape="a,b,k")=>
    bloodNumber("exchange_keys",JSON.stringify({...plan,...change}),member,shape,self,owner);
  for(const member of slots){
    expect(allowed(member)).toBe(1);
    for(const change of [{a:plan.b},{k:plan.a},{b:plan.k},{a:""},{k:"1".repeat(65)},{b:null},{extra:"x"}])
      expect(allowed(member,change)).toBe(0);
    expect(allowed(member,{},0)).toBe(0);
    expect(allowed(member,{},1,0)).toBe(0);
    expect(allowed(member,{},1,1,"a,b,k,x")).toBe(0);
  }
  expect(allowed("unknown")).toBe(0);
});

it("the X.509 policy uses the negotiated deadline and only the existing clock skew",()=>{
  const allow=(begin=61000,end=100000,kind="rsa",bits=3072)=>bloodNumber("exchange_certificate",
    kind,bits,bloodReal(begin),bloodReal(end),bloodReal(1000),bloodReal(100000));
  expect(allow()).toBe(1);
  expect(allow(61001)).toBe(0);
  expect(allow(100,99999)).toBe(0);
  expect(allow(100,200000,"ec")).toBe(0);
  expect(allow(100,200000,"rsa",2048)).toBe(0);
});
