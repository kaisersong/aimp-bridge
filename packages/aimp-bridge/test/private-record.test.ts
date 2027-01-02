import {it,expect} from "vitest";
import {mkdtempSync,rmSync,writeFileSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {BridgeStore} from "../src/store.ts";

it("refuses ambiguous stored credentials and configuration before loading a device identity",({onTestFinished})=>{
  const root=mkdtempSync(join(tmpdir(),"private-bridge-"));
  onTestFinished(()=>rmSync(root,{recursive:true,force:true}));
  const store=new BridgeStore(root);
  const input='{"deviceId":"old","deviceI\\u0064":"new"}';
  writeFileSync(store.keyPath(),input);
  writeFileSync(store.ownerPath(),input);
  writeFileSync(join(root,"config.json"),input);
  for(const read of [()=>store.loadKeyPair(),()=>store.loadOwnerCredentials(),()=>store.loadConfig()]){
    expect(read).toThrow("invalid_local_record");
  }
});

it.for([
  ["pins.json",'{"app@peer.example":null,"app@peer.exampl\\u0065":{}}'],
  ["pins.json",'{"app@peer.example":{"publicKeyB64":"a","publicKeyB6\\u0034":"b"}}'],
  ["pins.json",'{"app@peer.example":null}'],
  ["pins.json","[]"],
  ["inbox.json",'[{"inner":{"id":"evt1","\\u0069d":"evt2"}}]'],
  ["inbox.json",'[{"outer":{},"_aimp_profile":"prior","_aimp_profil\\u0065":"other"}]'],
  ["inbox.json",'[{"body":"\\uD800"}]'],
  ["event-cursor.json",'{"seq":17,"se\\u0071":12}'],
  ["event-cursor.json",'{"seq":9007199254740992}'],
  ["event-cursor.json",'{"seq":-1}'],
  ["event-cursor.json",'{"seq":1.5}'],
  ["event-cursor.json",'{"seq":"17"}'],
  ["event-cursor.json","{}"],
] as const)("does not use ambiguous or invalid %s data: %s",([file,data],{onTestFinished})=>{
  const root=mkdtempSync(join(tmpdir(),"aimp-state-"));
  onTestFinished(()=>rmSync(root,{recursive:true,force:true}));
  const store=new BridgeStore(root);
  writeFileSync(join(root,file),data);
  const read=()=>file==="inbox.json"?store.loadInbox():file==="pins.json"?store.loadPins():store.loadEventSeq();
  expect(read).toThrow(/^invalid_/);
});

it("does not wrap or reset a corrupt cursor during a reconnect",({onTestFinished})=>{
  const root=mkdtempSync(join(tmpdir(),"aimp-state-"));
  onTestFinished(()=>rmSync(root,{recursive:true,force:true}));
  const store=new BridgeStore(root);
  expect(store.loadEventSeq()).toBe(0);
  store.saveEventSeq(Number.MAX_SAFE_INTEGER);
  for(const candidate of [Number.MAX_SAFE_INTEGER+1,NaN,-2,0.5,Infinity,17]){
    expect(()=>store.saveEventSeq(candidate)).toThrow("invalid_event_sequence");
    expect(store.loadEventSeq()).toBe(Number.MAX_SAFE_INTEGER);
  }
});

it("never normalizes broken UTF-8 into a different local credential or identifier",({onTestFinished})=>{
  const root=mkdtempSync(join(tmpdir(),"aimp-state-"));
  onTestFinished(()=>rmSync(root,{recursive:true,force:true}));
  const store=new BridgeStore(root);
  const invalid=Buffer.concat([Buffer.from('{"deviceId":"'),Buffer.from([0xc3]),Buffer.from('"}')]);
  for(const file of [store.keyPath(),store.ownerPath(),join(root,"config.json")])writeFileSync(file,invalid);
  for(const read of [()=>store.loadKeyPair(),()=>store.loadOwnerCredentials(),()=>store.loadConfig()]){
    expect(read).toThrow("invalid_local_record");
  }
  writeFileSync(join(root,"config.json"),'{"deviceId":"前缀-�-合法"}');
  expect(store.loadConfig()?.deviceId).toBe("前缀-�-合法");
});
