import { createHash, randomUUID } from "node:crypto";
import { existsSync, readFileSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import {
  MAX_OFFLINE_TTL_MS, parseFederatedAddress, toAimpAgentUri, verifyRelayEnvelope,
  type RelayEnvelope,
} from "@aimp-relay/protocol";
import { resolveRelayUrl, type AimpBridgeClient, type FriendDirectory } from "./client.ts";
import { confirmLocal } from "./confirm-local.ts";
import { authorization, RuleBook } from "./rules.ts";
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
const read = (path:string) => existsSync(path) ? readFileSync(path,"utf8") : "";
const uid = /^[a-f0-9]{32}$/;

// Hash only the local authorization and its dependencies. No pairing codes,
// service paths, signing keys or webhook secrets are copied to the grant.
function localState(client:Client, coordinator:string, peer:string, keyword?:string) {
  const {store}=client;
  const config=store.requireConfig();
  const self=parseFederatedAddress(config.address);
  const members=[coordinator,peer].map(parseFederatedAddress);
  if (self.handle!==config.handle || self.normalized!==config.address || !config.deviceId || !config.relayUrl ||
      members.some((m,i)=>m.domain!==self.domain || m.normalized!==[coordinator,peer][i]) ||
      new Set([self.handle,...members.map(m=>m.handle)]).size!==3 ||
      resolveRelayUrl(undefined,config.relayUrl)!==resolveRelayUrl(config.relayUrl)) return;
  const service:ServicePolicy=JSON.parse(read(join(store.dataDir,"service.json"))||"null");
  const now=Date.now();
  if (!service?.revision || !service.dist || service.disabled || service.address!==config.address ||
      !(Date.parse(service.since)<=now && now<Date.parse(service.until))) return;
  const rules=new RuleBook(store.dataDir,service,config).read();
  if (keyword!==undefined && (typeof keyword!=="string" || !/^[a-zA-Z0-9_-]{1,64}$/.test(keyword))) return;
  const selected=members.map(m=>rules.find(r=>r.from===m.normalized));
  const links=selected.map(r=>r?.ownerLink);
  if (!selected.every((r,i)=>r?.enabled && r.target==="xiaok" && r.keyword===(i===0 ? keyword : undefined) && r.since<=now &&
        r.ownerLink && uid.test(r.ownerLink)) || links[0]===links[1]) return;
  const fingerprint=store.requireKeyPair().keyFingerprint;
  if (!fingerprint) return;
  const local=digest([config.relayUrl,config.deviceId,config.address,fingerprint,service,selected]);
  const since=Math.max(Date.parse(service.since),...selected.map(rule=>rule!.since));
  return {local,config,fingerprint,members,self,links,since,until:Date.parse(service.until)};
}

type Local = NonNullable<ReturnType<typeof localState>>;

type GroupIdentity=Pick<Local,"config"|"fingerprint"|"members"|"self">;
function eligible(directory:FriendDirectory, state:GroupIdentity, links:Local["links"]) {
  return state.members.every((member,index)=>{
    const matches=directory.friends.filter(f=>f.handle===member.handle);
    const friend=matches[0], link=friend?.owner_link;
    if (matches.length!==1 || friend?.status!=="active" || !link || link.status!=="active" || link.expires_at!==null ||
        ![member.handle,state.self.handle].includes(link.requester) || link.id!==links[index]) return false;
    const inbound=friend.my_exposed_agents?.filter(a=>a.address===state.config.address);
    const outbound=friend.peer_exposed_agents?.filter(a=>a.address===member.normalized);
    return inbound?.length===1 && inbound[0]?.agent_id===state.self.agentName &&
      outbound?.length===1 && outbound[0]?.agent_id===member.agentName && outbound[0].owner_handle===member.handle &&
      authorization(directory,state.config.address,member.normalized)?.ownerLink===link.id;
  });
}

function activeKey(device:Device, address:string) {
  const row=device as Device & {status?:string; revoked_at?:string; address?:string};
  if (!row.device_id || (row.status!==undefined && row.status!=="active") || row.revoked_at!=null ||
      (row.address!==undefined && row.address!==address)) return false;
  const key=Buffer.from(row.public_key_b64,"base64");
  return key.length===32 && key.toString("base64")===row.public_key_b64 &&
    "SHA256:"+createHash("sha256").update(key).digest("base64")===row.key_fingerprint;
}

async function participants(client:Client, state:GroupIdentity & {links?:Local["links"]}) {
  const {config,fingerprint,members}=state;
  const [directory,records]=await Promise.all([
    client.listFriends(config.relayUrl,(c,key)=>c.address===config.address && c.handle===config.handle &&
      c.deviceId===config.deviceId && c.relayUrl===config.relayUrl && key===fingerprint),
    Promise.all(members.map(m=>client.resolveAddress(m.normalized,config.relayUrl))),
  ]);
  const links=state.links ?? members.map(m=>directory.friends.find(f=>f.handle===m.handle)?.owner_link?.id);
  if (links.length!==2 || links[0]===links[1] || !links.every(key=>typeof key==="string" && uid.test(key)) ||
      !eligible(directory,state,links)) return;
  const pins=client.store.loadPins();
  const devices=new Map<string,Device>();
  for (const [i,record] of records.entries()) {
    const address=members[i]!.normalized;
    if (record.address!==address || record.aimp_uri!==toAimpAgentUri(address)) return;
    const pin=pins[address];
    // Never choose an arbitrary key for a multi-device address.
    const candidates=record.devices.filter(d=>activeKey(d,address) && (!pin ||
      (pin.address===address && pin.publicKeyB64===d.public_key_b64 && pin.keyFingerprint===d.key_fingerprint)));
    if (candidates.length!==1) return;
    devices.set(address,candidates[0]!);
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
  if (!fingerprint || !config.deviceId || !config.relayUrl || self.handle!==config.handle ||
      self.agentName!==config.agentName || self.normalized!==config.address ||
      members.some((m,i)=>m.domain!==self.domain || m.normalized!==[a,b][i]) ||
      new Set([self.handle,...members.map(m=>m.handle)]).size!==3 ||
      resolveRelayUrl(undefined,config.relayUrl)!==resolveRelayUrl(config.relayUrl)) return;
  const live=await participants(client,{config,fingerprint,self,members});
  if (!live || digest(config)!==digest(client.store.requireConfig()) ||
      fingerprint!==client.store.requireKeyPair().keyFingerprint) return;
  return {stamp:digest([config,fingerprint,live.links,live.binding]),devices:live.devices};
}

function readGroups(raw:string):Grant[] {
  if (!raw) return [];
  const grants:Grant[]=JSON.parse(raw);
  if (!Array.isArray(grants) || grants.length>32 ||
      grants.some(g=>!g || typeof g.keyword!=="string" || !g.keyword || !uid.test(g.id)) ||
      new Set(grants.map(g=>JSON.stringify([g.coordinator,g.peer]))).size!==grants.length) throw Error("invalid group registry");
  return grants;
}

function unpack(client:Client, grant:Grant) {
  const {id,target,coordinator,peer,since,until,keyword}=grant;
  if (typeof id!=="string" || !uid.test(id) || target!=="xiaok" ||
      !Number.isSafeInteger(since) || !(since<=Date.now() && Date.now()<until)) return;
  const state=localState(client,coordinator,peer,keyword);
  if (!state || state.local!==grant.local || state.until!==until || since<state.since) return;
  return {grant,state,policy:{id,target,coordinator,peer,since,until,...(keyword?{keyword}:{})}};
}

function readGrant(client:Client, coordinator?:string, peer?:string) {
  // A damaged optional registry cannot replace or disable the existing group.
  try {
    const raw=read(pathFor(client));
    if (raw) {
      const grant:Grant=JSON.parse(raw);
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

function inScope(e:RelayEnvelope, grant:Grant, self:string, now:number) {
  const p=e.payload;
  if (e.to!==self || (e.from!==grant.coordinator && e.from!==grant.peer) ||
      !p || p.aimp!=="1.0" || p.source_level!=="peer" || !["propose","deliver"].includes(p.act) ||
      Object.keys(p).sort().join(",")!=="act,aimp,body,from,id,source_level,thread_id,to,ts" ||
      p.from!==toAimpAgentUri(e.from) || !Array.isArray(p.to) || p.to.length!==1 || p.to[0]!==toAimpAgentUri(self) ||
      typeof p.body!=="string" || !p.body.trim() || p.body.length>4000 ||
      typeof p.id!=="string" || !/^[a-zA-Z0-9_-]{1,128}$/.test(p.id) ||
      typeof p.thread_id!=="string" || !/^[a-zA-Z0-9_-]{1,128}$/.test(p.thread_id)) return false;
  const sent=Date.parse(e.sent_at), created=Date.parse(p.ts), expires=Date.parse(e.expires_at);
  return grant.since<=created && created<=sent && sent-created<=300000 && sent<=now &&
    now<expires && expires-sent<=MAX_OFFLINE_TTL_MS;
}

// The collaboration engine additionally validates its own framing, role,
// thread and state transitions. Recheck this grant before each turn and send.
export async function authorizeCollab(client:Client, coordinator:string, peer:string, e?:RelayEnvelope):Promise<CollabPolicy|undefined> {
  const data=readGrant(client,coordinator,peer);
  if (!data || data.grant.coordinator!==coordinator || data.grant.peer!==peer) return;
  const {grant,state,policy}=data;
  const self=state.config.address;
  if (e && !inScope(e,grant,self,Date.now())) return;
  const live=await participants(client,state);
  if (!live || grant.participants!==live.binding) return;
  if (e) {
    const signer=live.devices.get(e.from);
    if (!signer || e.sender_key_id!==signer.key_fingerprint ||
        !(await verifyRelayEnvelope(e,signer.public_key_b64,{isRelayReplay:true})).ok) return;
    if (readGrant(client,coordinator,peer)?.grant.id!==grant.id || !inScope(e,grant,self,Date.now())) return;
    // Group frames share one evidence namespace even though ordinary letters only
    // deduplicate within a sender. A peer cannot reuse the coordinator's evidence ID.
    if (client.store.loadInbox().some(({outer})=>outer.to===self && outer.from!==e.from &&
        (outer.from===coordinator || outer.from===peer) && outer.payload.id===e.payload.id)) return;
    await client.processInboundEnvelope(e,true,state.config.relayUrl);
    // A colliding nonce or event ID alone never proves that this message was saved.
    if (!client.store.loadInbox().some(({outer:m})=>m.id===e.id && m.from===e.from && m.to===e.to &&
        m.sig===e.sig && m.payload_hash===e.payload_hash) || !inScope(e,grant,self,Date.now())) return;
  }
  return readGrant(client,coordinator,peer)?.grant.id===grant.id ? policy : undefined;
}

const usage="collab status | enable --coordinator ADDRESS --peer ADDRESS | disable | list | add --coordinator ADDRESS --peer ADDRESS --keyword TAG | remove --coordinator ADDRESS --peer ADDRESS";
const failure="请确认两个本人账号均已关联、双向 L3、设备密钥有效，并分别启用无关键词的 xiaok 规则。";

export async function collab(client:Client, args:string[], flags:Record<string,string>, confirm=confirmLocal(flags)) {
  const [action="status"]=args;
  if (["add","remove","list"].includes(action)) {
    if (args.length>1) throw Error(usage);
    return editGroup(client,action,flags,confirm);
  }
  const options=["data-dir","confirm-stdin",...(action==="enable"?["coordinator","peer"]:[])];
  if (args.length>1 || !["enable","disable","status"].includes(action) ||
      Object.keys(flags).some(k=>!options.includes(k))) throw Error(usage);
  const path=pathFor(client), before=read(path);
  if (action==="status") {
    const policy=readCollabPolicy(client);
    const live=policy && await authorizeCollab(client,policy.coordinator,policy.peer);
    console.log(JSON.stringify({enabled:!!live,state:live?"active":before?"stale":"disabled",...live}));
    return;
  }
  let grant:Grant|undefined;
  if (action==="enable") {
    const {coordinator,peer}=flags;
    if (!coordinator || !peer) throw Error(usage);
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
  const allowed=["data-dir","confirm-stdin",...(action==="list"?[]:["coordinator","peer"]),...(action==="add"?["keyword"]:[])];
  if (Object.keys(flags).some(k=>!allowed.includes(k))) throw Error(usage);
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
  const {coordinator,peer,keyword}=flags;
  if (!coordinator || !peer || (action==="add" && !keyword)) throw Error(usage);
  const existing=groups.find(g=>g.coordinator===coordinator && g.peer===peer);
  const next=groups.filter(g=>g!==existing);
  if (action==="remove") {
    if (!existing) throw Error("协作组不存在");
    await confirm(action,"仅移除这组协作授权，保留单独的自动处理规则。\n"+JSON.stringify({coordinator,peer}));
  } else {
    if (existing || groups.length>=32) throw Error("协作组已存在或达到上限，替换前请先确认移除旧组");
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
      readGrant(client,coordinator,peer)?.grant.id!==data.grant.id)return;
  return {policy:data.policy,devices:live.devices};
}
