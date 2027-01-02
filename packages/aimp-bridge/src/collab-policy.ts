import {collaborationEvidence} from "./store.ts";
import {authorizedReceiver} from "./service-identity.ts";
import {readPrivateText,privateRecord} from "./private-record.ts";
import { selectDevice } from "./device-directory.ts";
import { createHash, randomUUID } from "node:crypto";
import { existsSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import {
  bloodNumber, bloodReal, documentSnapshot, sameWire, textEnvelope, parseFederatedAddress, verifyRelayEnvelope,
  type RelayEnvelope,
} from "@aimp-relay/protocol";
import { resolveRelayUrl, type AimpBridgeClient, type FriendDirectory } from "./client.ts";
import { confirmLocal } from "./confirm-local.ts";
import { RuleBook } from "./rules.ts";
import type { ServicePolicy } from "./service.ts";

export type CollabPolicy = {
  id:string; coordinator:string; peer:string; since:number; until:number; target:"xiaok"; keyword?:string;
};
type Grant = CollabPolicy & { local:string; participants:string };
type Device = Awaited<ReturnType<AimpBridgeClient["resolveAddress"]>>["devices"][number];
type Client = AimpBridgeClient;
const pathFor = (client:Client) => join(client.store.dataDir,"collab-policy.json");
const groupPath = (client:Client) => join(client.store.dataDir,"collab-groups.json");
const digest = (v:unknown) => createHash("sha256").update(JSON.stringify(v)).digest("hex");
const read = (path:string) => existsSync(path) ? readPrivateText(path,"invalid_local_record") : "";

// Hash only the local authorization and its dependencies. No pairing codes,
// service paths, signing keys or webhook secrets are copied to the grant.
function localState(client:Client, coordinator:string, peer:string, keyword?:string) {
  const {store}=client;
  const config=store.requireConfig();
  const self=parseFederatedAddress(config.address);
  const members=[coordinator,peer].map(parseFederatedAddress);
  if (!config.deviceId || !config.relayUrl || !memberSet(config,coordinator,peer) ||
      resolveRelayUrl(undefined,config.relayUrl)!==resolveRelayUrl(config.relayUrl)) return;
  const service:ServicePolicy=privateRecord(read(join(store.dataDir,"service.json"))||"null","invalid_service_policy");
  const now=Date.now();
  if (!service?.revision || !service.dist || service.disabled || !authorizedReceiver(client,service,config) ||
      !(Date.parse(service.since)<=now && now<Date.parse(service.until))) return;
  const rules=new RuleBook(store.dataDir,service,config).read();
  const selected=members.map(m=>rules.find(r=>r.from===m.normalized));
  const links=selected.map(r=>r?.ownerLink);
  const shape=selected.map(rule=>rule?{
    enabled:rule.enabled,target:rule.target,ownerLink:rule.ownerLink,keyword:rule.keyword,since:rule.since,
  }:null);
  if(!bloodNumber("collab_rules",JSON.stringify({a:shape[0],b:shape[1],keyword}),BigInt(now)))return;
  const fingerprint=store.requireKeyPair().keyFingerprint;
  if (!fingerprint) return;
  const local=digest([config.relayUrl,config.deviceId,config.address,fingerprint,service,selected]);
  const since=Math.max(Date.parse(service.since),...selected.map(rule=>rule!.since));
  return {local,config,fingerprint,members,self,links,since,until:Date.parse(service.until)};
}

type Local = NonNullable<ReturnType<typeof localState>>;

type GroupIdentity=Pick<Local,"config"|"fingerprint"|"members"|"self">;
function memberSet(config:GroupIdentity["config"],a:string,b:string) {
  const {address:self,handle,agentName}=config;
  return bloodNumber("collab_members",JSON.stringify({self,a,b,handle,agentName}))===1;
}

function eligible(directory:FriendDirectory,state:GroupIdentity,links:Local["links"]) {
  const [a,b]=state.members.map(m=>m.normalized);
  const [left,right]=links;
  return bloodNumber("collab_links",JSON.stringify({self:state.config.address,a,b,left,right,friends:directory.friends}))===1;
}

async function participants(client:Client, state:GroupIdentity & {links?:Local["links"]}) {
  const {config,fingerprint,members}=state;
  const [directory,records]=await Promise.all([
    client.listFriends(config.relayUrl,(c,key)=>c.address===config.address && c.handle===config.handle &&
      c.deviceId===config.deviceId && c.relayUrl===config.relayUrl && key===fingerprint),
    Promise.all(members.map(m=>client.resolveAddress(m.normalized,config.relayUrl))),
  ]);
  const links=state.links ?? members.map(m=>directory.friends.find(f=>f.handle===m.handle)?.owner_link?.id);
  if (!eligible(directory,state,links))return;
  const pins=client.store.loadPins();
  const devices=new Map<string,Device>();
  for (const [i,record] of records.entries()) {
    const address=members[i]!.normalized;
    const device=selectDevice(record,address,{action:"participant",pin:pins[address]});
    if (!device) return;
    devices.set(address,device);
  }
  const binding=digest([...devices].map(([address,d])=>[address,d.device_id,d.key_fingerprint]));
  return {binding,devices,links};
}

// An initiator does not need a local inbox service. Capture the same live
// signed directory, owner links, current devices and local pins as a receiver.
export async function coordinatorBinding(client:Client, a:string, b:string) {
  const config=client.store.requireConfig();
  const fingerprint=client.store.requireKeyPair().keyFingerprint;
  const self=parseFederatedAddress(config.address);
  const members=[a,b].map(parseFederatedAddress);
  if (!fingerprint || !config.deviceId || !config.relayUrl || !memberSet(config,a,b) ||
      resolveRelayUrl(undefined,config.relayUrl)!==resolveRelayUrl(config.relayUrl)) return;
  const live=await participants(client,{config,fingerprint,self,members});
  if (!live || digest(config)!==digest(client.store.requireConfig()) ||
      fingerprint!==client.store.requireKeyPair().keyFingerprint) return;
  return {stamp:digest([config,fingerprint,live.links,live.binding]),devices:live.devices};
}

function readGroups(raw:string):Grant[] {
  if (!raw) return [];
  const grants:Grant[]=privateRecord(raw);
  if (!bloodNumber("collab_registry",JSON.stringify({entries:grants}))) throw Error("invalid group registry");
  return grants;
}

function unpack(client:Client, grant:Grant) {
  const {id,target,coordinator,peer,since,until,keyword}=grant;
  const state=localState(client,coordinator,peer,keyword);
  if (!state) return;
  const current={local:state.local,since:state.since,until:state.until};
  if (!bloodNumber("collab_grant",JSON.stringify({grant,current}),BigInt(Date.now()))) return;
  return {grant,state,policy:{id,target,coordinator,peer,since,until,...(keyword?{keyword}:{})}};
}

function readGrant(client:Client, coordinator?:string, peer?:string) {
  // A damaged optional registry cannot replace or disable the existing group.
  try {
    const raw=read(pathFor(client));
    if (raw) {
      const grant:Grant=privateRecord(raw);
      if (grant.keyword===undefined && (!coordinator || (grant.coordinator===coordinator && grant.peer===peer))) {
        const legacy=unpack(client,grant);
        if (legacy) return legacy;
      }
    }
  } catch { /* No active legacy grant */ }
  if (coordinator && peer) try {
    const grant=readGroups(read(groupPath(client))).find(g=>g.coordinator===coordinator && g.peer===peer);
    if (grant) return unpack(client,grant);
  } catch { /* Fail closed */ }
}

// A grant may be replaced during an awaited directory or signature read.
// Check the entire original snapshot, including device and owner bindings.
function stillGranted(client:Client, expected:Grant) {
  const current=readGrant(client,expected.coordinator,expected.peer)?.grant;
  return !!current && digest(current)===digest(expected);
}

// The idle poll path does no network I/O. It never confers authority to act.
export function readCollabPolicy(client:Client, coordinator?:string, peer?:string):CollabPolicy|undefined {
  return readGrant(client,coordinator,peer)?.policy;
}
export function readCollabPolicies(client:Client):CollabPolicy[] {
  const legacy=readCollabPolicy(client);
  const active=legacy?[legacy]:[];
  try {
    for (const g of readGroups(read(groupPath(client)))) {
      const loaded=unpack(client,g);
      if (loaded) active.push(loaded.policy);
    }
  } catch { /* Never broaden access on a corrupt file */ }
  return active;
}

export function inCollabScope(e:RelayEnvelope, grant:CollabPolicy, self:string, now:number) {
  if (!textEnvelope(e,"collab"))return false;
  return bloodNumber("collab_window",Number(e.to===self),Number(e.from===grant.coordinator || e.from===grant.peer),
    bloodReal(grant.since),bloodReal(Date.parse(e.payload.ts)),bloodReal(Date.parse(e.sent_at)),
    bloodReal(now),bloodReal(Date.parse(e.expires_at)),bloodReal(grant.until))===1;
}

// The collaboration engine additionally validates its own framing, role,
// thread and state transitions. Recheck this grant before each turn and send.
export async function authorizeCollab(client:Client, coordinator:string, peer:string, e?:RelayEnvelope):Promise<CollabPolicy|undefined> {
  const data=readGrant(client,coordinator,peer);
  if (!data || data.grant.coordinator!==coordinator || data.grant.peer!==peer) return;
  const {grant,state,policy}=data;
  const self=state.config.address;
  const source=e;
  if (e!==undefined) {
    try { e=documentSnapshot(e); } catch { return; }
    if (!e || !inCollabScope(e,grant,self,Date.now())) return;
  }
  const wire=JSON.stringify(e);
  const unchanged=()=>source===undefined || sameWire(source,wire);
  const live=await participants(client,state);
  if (!live || grant.participants!==live.binding || !unchanged()) return;
  if (e) {
    const signer=live.devices.get(e.from);
    if (!signer || e.sender_key_id!==signer.key_fingerprint ||
        !(await verifyRelayEnvelope(e,signer.public_key_b64,{isRelayReplay:true})).ok) return;
    if (!unchanged() || !stillGranted(client,grant) || !inCollabScope(e,grant,self,Date.now())) return;
    const scope={coordinator,peer,since:grant.since,until:grant.until};
    if (!collaborationEvidence(client.store.loadInbox(),e,scope,false)) return;
    try {
      await client.processInboundEnvelope(e,true,state.config.relayUrl,scope);
    } catch (error) {
      if (error instanceof Error && error.message==="collab_evidence_conflict") return;
      throw error;
    }
    if (!unchanged() || !collaborationEvidence(client.store.loadInbox(),e,scope,true)) return;
  }
  return stillGranted(client,grant) ? policy : undefined;
}

const usage="collab status | enable --coordinator ADDRESS --peer ADDRESS | disable | list | add --coordinator ADDRESS --peer ADDRESS --keyword TAG | remove --coordinator ADDRESS --peer ADDRESS";
const failure="请确认两个本人账号均已关联、双向 L3、设备密钥有效，并分别启用无关键词的 xiaok 规则。";

export async function collab(client:Client, args:string[], flags:Record<string,string>, confirm=confirmLocal(flags)) {
  const [action="status"]=args;
  const names=Object.fromEntries(Object.entries(flags).map(([name,value])=>[name,!!value]));
  const command=bloodNumber("collab_command",JSON.stringify({action,flags:names}),args.length);
  if (!command) throw Error(usage);
  if (command>=4) return editGroup(client,action,flags,confirm);
  const path=pathFor(client), before=read(path);
  if (action==="status") {
    const policy=readCollabPolicy(client);
    const live=policy && await authorizeCollab(client,policy.coordinator,policy.peer);
    console.log(JSON.stringify({enabled:!!live,state:live?"active":before?"stale":"disabled",...live}));
    return;
  }
  let grant:Grant|undefined;
  if (action==="enable") {
    const coordinator=flags.coordinator!, peer=flags.peer!;
    const initial=localState(client,coordinator,peer);
    if (!initial) throw Error(failure);
    const first=await participants(client,initial);
    if (!first) throw Error(failure);
    await confirm(action,"允许三方自动协作，替换本机现有协作组。仅处理启用后的新文本任务。"+
      "允许使用模型，在此组内分享任务文本、讨论和结果。\n"+
      JSON.stringify({receiver:initial.config.address,coordinator,peer,target:"xiaok",until:new Date(initial.until).toISOString()}));
    const current=localState(client,coordinator,peer);
    if (!current || current.local!==initial.local || (await participants(client,current))?.binding!==first.binding ||
        localState(client,coordinator,peer)?.local!==initial.local) throw Error("授权已变化，请重新确认");
    grant={id:randomUUID().replaceAll("-",""),coordinator,peer,target:"xiaok",since:Date.now(),until:initial.until,
      local:initial.local,participants:first.binding};
  } else {
    if (!before) throw Error("本机未启用协作组");
    await confirm(action,"关闭本机三方协作。保留现有好友权限与单独的自动处理规则。");
  }
  const lock=path+".tmp";
  writeFileSync(lock,grant ? JSON.stringify(grant) : "",{flag:"wx",mode:0o600});
  try {
    if (before!==read(path)) throw Error("本机协作组已变化，请重新确认");
    if (grant) renameSync(lock,path);
    else { unlinkSync(path); unlinkSync(lock); }
  } catch (error) { if (existsSync(lock)) unlinkSync(lock); throw error; }
  const policy=readCollabPolicy(client);
  console.log(JSON.stringify({enabled:!!policy,state:policy?"active":"disabled",...policy}));
}

async function editGroup(client:Client, action:string, flags:Record<string,string>, confirm:ReturnType<typeof confirmLocal>) {
  const path=groupPath(client), before=read(path), groups=readGroups(before);
  if (action==="list") {
    const rows=[];
    for (const {id,coordinator,peer,keyword,since,until} of groups) {
      const policy=await authorizeCollab(client,coordinator,peer);
      rows.push({id,coordinator,peer,keyword,since,until,state:policy?.id===id?"active":"stale"});
    }
    console.log(JSON.stringify({groups:rows}));
    return;
  }
  const coordinator=flags.coordinator!, peer=flags.peer!, keyword=flags.keyword;
  const existing=groups.find(g=>g.coordinator===coordinator && g.peer===peer);
  const next=groups.filter(g=>g!==existing);
  const change=bloodNumber("collab_change",Number(action==="remove"),Number(!!existing),groups.length);
  if (action==="remove") {
    if (change!==1) throw Error("协作组不存在");
    await confirm(action,"仅移除这组协作授权，保留单独的自动处理规则。\n"+JSON.stringify({coordinator,peer}));
  } else {
    if (change!==2) throw Error("协作组已存在或达到上限，替换前请先确认移除旧组");
    const initial=localState(client,coordinator,peer,keyword);
    const first=initial && await participants(client,initial);
    if (!first || !initial) throw Error("请检查本人关联、双向 L3、协调人收件关键词与伙伴的无关键词规则");
    await confirm(action,"新增本人协作组，允许两端直接交换带此项目标记的任务、初稿与评语，并把修订稿回传协调人。保留其他组。\n"+
      JSON.stringify({receiver:initial.config.address,coordinator,peer,keyword,until:new Date(initial.until).toISOString()}));
    const current=localState(client,coordinator,peer,keyword);
    if (current?.local!==initial.local || (await participants(client,current))?.binding!==first.binding ||
        localState(client,coordinator,peer,keyword)?.local!==initial.local) throw Error("授权已变化，请重新确认");
    next.push({id:randomUUID().replaceAll("-",""),target:"xiaok",coordinator,peer,keyword,since:Date.now(),
      until:initial.until,local:initial.local,participants:first.binding});
  }
  const lock=path+".tmp";
  writeFileSync(lock,JSON.stringify(next),{flag:"wx",mode:0o600});
  try {
    if (before!==read(path)) throw Error("协作组已变化，请重新确认");
    renameSync(lock,path);
  } catch (error) { if (existsSync(lock)) unlinkSync(lock); throw error; }
  console.log(JSON.stringify({action,coordinator,peer,keyword,enabled:action==="add"}));
}

// File processing additionally requires a separate opt-in. Reuse the original
// group checks without treating an ordinary collaboration grant as file consent.
export async function attachmentMembers(client:Client, coordinator:string, peer:string) {
  const data=readGrant(client,coordinator,peer);
  if(!data||data.policy.keyword||data.policy.coordinator!==coordinator||data.policy.peer!==peer)return;
  const live=await participants(client,data.state);
  if(!live||live.binding!==data.grant.participants||
      !stillGranted(client,data.grant))return;
  return {policy:data.policy,devices:live.devices};
}
