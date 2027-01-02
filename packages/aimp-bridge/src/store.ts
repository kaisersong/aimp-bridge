import {bloodNumber, bloodReal, bloodText, inboxVisible} from "@aimp-relay/protocol";
import {groupProfile, needsGroupSeal} from "./group-profile.ts";
import {readPrivateText,privateRecord,privateRows} from "./private-record.ts";
import { existsSync, mkdirSync, readFileSync, writeFileSync, renameSync, linkSync, rmSync, openSync, fsyncSync, closeSync } from "node:fs";
import { createHash, randomUUID } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import { locked, digest, trackingAvailable } from "./reply-store.ts";
import { homedir } from "node:os";
import { join } from "node:path";
import type {
  ApprovalObject,
  RelayEnvelope,
  DowngradedInboundMessage,
  SerializedKeyPair,
} from "@aimp-relay/protocol";

export interface BridgeConfig {
  relayUrl: string;
  address: string;
  handle: string;
  deviceId: string;
  agentName: string;
  runtime: string;
}

export interface OwnerCredentials {
  relayUrl: string;
  handle: string;
  domain: string;
  ownerToken: string;
  savedAt: string;
}

export interface PinnedPeer {
  address: string;
  publicKeyB64: string;
  keyFingerprint: string;
  pinnedAt: string;
}

export interface StoredApprovalCard {
  id: string;
  approvalObject: ApprovalObject;
  objectHash: string;
  triggerSource: {
    fromAddress?: string;
    senderKeyFingerprint?: string;
    trust?: string;
    messageHash?: string;
    summary?: string;
  };
  status: "pending" | "approved" | "denied";
  createdAt: string;
  expiresAt: string;
  consumedAt?: string;
}

export type EvidenceScope=Readonly<{coordinator:string;peer:string;since:number;until:number}>;
type InboxTrust={peer:PinnedPeer;previous:boolean;current:()=>boolean;evidence?:EvidenceScope};

// Only equality flags are sent to Blood. The mailbox calls this inside its
// exclusive writer section, before either a pin or a journal row is written.
export function collaborationEvidence(inbox:readonly DowngradedInboundMessage[],e:RelayEnvelope,
    scope:EvidenceScope,persisted:boolean) {
  const actor=(sender:string)=>2*Number(sender===scope.coordinator)+4*Number(sender===scope.peer);
  const id=e.id??e.nonce;
  const rows=Uint8Array.from(inbox,({outer:m})=>
    Number(m.to===e.to) + actor(m.from) + 8*Number(m.from===e.from) +
    16*Number(m.payload?.id===e.payload.id) + 32*Number((m.id??m.nonce)===id) +
    64*Number(m.sig===e.sig) + 128*Number(m.payload_hash===e.payload_hash));
  return bloodNumber("collab_evidence",rows,actor(e.from),Number(persisted),
    bloodReal(Date.now()),bloodReal(scope.since),bloodReal(scope.until),bloodReal(Date.parse(e.expires_at)))===1;
}

// This field belongs to the journal only. Wire, SDK and MCP values keep
// their original shape, including for messages stored by older clients.
type JournalEntry=DowngradedInboundMessage & {_aimp_profile?:string};
type InboxEnrollment = Readonly<{tag:string|undefined}>;
export class InboxEnrollmentChanged extends Error {
  constructor() {super("enrollment_changed");}
}

function inboxView(cfg:BridgeConfig|null,expected?:InboxEnrollment) {
  const tag=cfg?digest(["aimp-profile-v1",cfg.relayUrl,cfg.deviceId,cfg.handle,cfg.address]):undefined;
  if(expected && expected.tag!==tag)throw new InboxEnrollmentChanged();
  return {
    tag,
    visible(m:JournalEntry) {
      if(!m?.outer || !m.inner || typeof m.toAddress!=="string" || !m.toAddress)return false;
      const recipient=!cfg?0:cfg.address===m.toAddress?1:2;
      const binding=m._aimp_profile===undefined?0:m._aimp_profile===tag?1:2;
      const consistent=(m.outer.to===undefined || m.outer.to===m.toAddress) &&
        (m.outer.from===undefined || m.outer.from===m.fromAddress) &&
        (m.outer.id===undefined || m.outer.id===m.envelopeId);
      return inboxVisible[recipient][binding][Number(consistent)]===true;
    }
  };
}

function eventNumber(value:string) {
  if(value==="!")throw Error("invalid_event_sequence");
  return Number(value);
}

export function eventSequenceValue(mode:0|1|2,seq:number,prior=0) {
  return eventNumber(bloodText("event_sequence",24,mode,bloodReal(typeof seq==="number"?seq:NaN),bloodReal(prior)));
}

export class BridgeStore {
  readonly dataDir: string;
  readonly keysDir: string;

  constructor(dataDir?: string, { create = true } = {}) {
    this.dataDir = dataDir ?? process.env.AIMP_BRIDGE_DATA_DIR ?? join(homedir(), ".aimp-bridge");
    this.keysDir = join(this.dataDir, "keys");
    if (create) mkdirSync(this.keysDir, { recursive: true, mode: 0o700 });
  }

  private readJson<T>(filePath: string, fallback: T): T {
    if (!existsSync(filePath)) return fallback;
    const text=readPrivateText(filePath);
    return privateRecord<T>(text);
  }

  private writeJson(filePath: string, data: unknown, mode = 0o600, createOnly=false): void {
    const temp = filePath + "." + randomUUID() + ".tmp";
    try {
      const fd = openSync(temp, "wx", mode);
      try {
        writeFileSync(fd, JSON.stringify(data, null, 2) + "\n");
        fsyncSync(fd);
      } finally { closeSync(fd); }
      if(createOnly)linkSync(temp,filePath);
      else renameSync(temp, filePath);
    } finally {
      rmSync(temp, {force:true});
    }
  }

  private serialize<T>(work: (db?:DatabaseSync) => T) {
    return trackingAvailable ? locked(this.dataDir, work) : work();
  }

  keyPath(): string {
    return join(this.keysDir, "device.key.json");
  }

  ownerPath(): string {
    return join(this.keysDir, "owner.key.json");
  }

  // Bootstrap/import does not require the tracking feature or create its
  // database. Network enrollment always uses the guarded variants below.
  saveKeyPair(kp: SerializedKeyPair): void {
    if(!needsGroupSeal(this.dataDir))return this.writeJson(this.keyPath(),kp,0o600);
    this.serialize(()=>{
      this.sealGroups();
      this.writeJson(this.keyPath(),kp,0o600);
    });
  }

  // Before replacing either half of a legacy enrollment, reserve the
  // original SQLite database and all file shards for the departing identity.
  private sealGroups(){
    if(needsGroupSeal(this.dataDir))
      groupProfile(this.dataDir,this.loadConfig(),this.loadKeyPair()?.keyFingerprint,undefined,true);
  }

  groupDirectory(override?:string,current?:()=>void){
    const read=()=>{
      current?.();
      const result=groupProfile(this.dataDir,this.loadConfig(),this.loadKeyPair()?.keyFingerprint,override);
      current?.();
      return result;
    };
    return needsGroupSeal(this.dataDir)?this.serialize(read):read();
  }

  // No network access under the cross-process lock. Concurrent non-forced
  // initializations reuse the winner, including when multiple CLIs start.
  initializeKey(candidate:SerializedKeyPair,previous:SerializedKeyPair|null,force:boolean) {
    return this.serialize(()=>{
      const current=this.loadKeyPair();
      if (current && !force) return current;
      if (current?.keyFingerprint!==previous?.keyFingerprint) throw Error("enrollment_changed");
      this.sealGroups();
      this.writeJson(this.keyPath(),candidate,0o600);
      return candidate;
    });
  }

  loadKeyPair(): SerializedKeyPair | null {
    return this.readJson<SerializedKeyPair | null>(this.keyPath(), null);
  }

  requireKeyPair(): SerializedKeyPair {
    const kp = this.loadKeyPair();
    if (!kp) throw new Error(`No device keypair found in ${this.dataDir}. Run 'aimp-bridge init' first.`);
    return kp;
  }

  saveOwnerCredentials(creds: OwnerCredentials,previous?:OwnerCredentials|null): void {
    if (previous===undefined) return this.writeJson(this.ownerPath(),creds,0o600);
    this.serialize(()=>{
      if (JSON.stringify(previous)!==JSON.stringify(this.loadOwnerCredentials()))
        throw Error("enrollment_changed");
      this.writeJson(this.ownerPath(),creds,0o600);
    });
  }

  loadOwnerCredentials(): OwnerCredentials | null {
    return this.readJson<OwnerCredentials | null>(this.ownerPath(), null);
  }

  requireOwnerCredentials(): OwnerCredentials {
    const creds = this.loadOwnerCredentials();
    if (!creds) throw new Error(`No owner credentials found in ${this.dataDir}. Run 'aimp-bridge owner-register --handle <handle>' first.`);
    return creds;
  }

  saveConfig(cfg: BridgeConfig,guard?:{fp:string;previous:BridgeConfig|null}): void {
    const config=join(this.dataDir,"config.json");
    // Importing a first profile for a read-only check must not create a
    // tracking DB. An exclusive link cannot replace a racing registration.
    if(!guard && !existsSync(config) && !needsGroupSeal(this.dataDir) &&
       !existsSync(join(this.dataDir,"inbox.json")) && !existsSync(join(this.dataDir,"reply-index.sqlite"))){
      try {return this.writeJson(config,cfg,0o600,true);}
      catch(error) {
        const code=(error as NodeJS.ErrnoException)?.code;
        if(code==="EEXIST")throw Error("enrollment_changed");
        if(code!=="EPERM" && code!=="ENOTSUP" && code!=="EOPNOTSUPP")throw error;
        // Some volumes have no hard links. Use the ordinary locked path.
      }
    }
    // Even an empty mailbox can have live MCP subscribers. Switching
    // profiles and allocating events must take the same lock.
    this.serialize(()=>{
      const old=this.loadConfig();
      if (guard && (this.loadKeyPair()?.keyFingerprint!==guard.fp ||
        JSON.stringify(old)!==JSON.stringify(guard.previous))) throw Error("enrollment_changed");
      this.sealGroups();
      // Seal untagged historical rows before replacing a known profile.
      // A crash between the renames leaves the old profile fully readable.
      const view=inboxView(old);
      if (view.tag && view.tag!==inboxView(cfg).tag) {
        const all=this.readJournal();
        let changed=false;
        for(const row of all)if(row?._aimp_profile===undefined && view.visible(row)){
          row._aimp_profile=view.tag;
          changed=true;
        }
        if(changed)this.writeJson(join(this.dataDir,"inbox.json"),all);
      }
      this.writeJson(config,cfg);
    });
  }

  loadConfig(): BridgeConfig | null {
    return this.readJson<BridgeConfig | null>(join(this.dataDir, "config.json"), null);
  }

  requireConfig(): BridgeConfig {
    const cfg = this.loadConfig();
    if (!cfg) throw new Error(`Device not enrolled in ${this.dataDir}. Run 'aimp-bridge enroll' first.`);
    return cfg;
  }

  loadPins(): Record<string, PinnedPeer> {
    const file=join(this.dataDir,"pins.json");
    if(!existsSync(file))return {};
    const pins=privateRecord<Record<string,PinnedPeer>>(readPrivateText(file,"invalid_pin_record"),"invalid_pin_record",Number.MAX_SAFE_INTEGER);
    if(!pins || typeof pins!=="object" || Array.isArray(pins) || Object.entries(pins).some(([key,pin])=>
      !pin || typeof pin!=="object" || pin.address!==key))throw Error("invalid_pin_record");
    return pins;
  }

  pinPeer(peer: PinnedPeer): void {
    this.serialize(() => this.savePin(peer));
  }

  // Fingerprints are computed before locking. Check the enrollment and
  // every peer (including repeated addresses) against the live pins before
  // either updating the verified roster or replacing the peer file.
  pinGroupPeers(peers:readonly {peer:PinnedPeer;verified:boolean;revoked:boolean}[],
                current:()=>void,saveRoster?:()=>void) {
    this.serialize(()=>{
      current();
      const pins=this.loadPins();
      let changed=false;
      for(const {peer,verified,revoked} of peers){
        const address=peer.address.toLowerCase();
        const old=pins[address];
        const effect=bloodNumber("group_pin",Number(verified),Number(revoked),Number(!!old),
          Number(old?.address===address),Number(old?.keyFingerprint===peer.keyFingerprint),
          Number(old?.publicKeyB64===peer.publicKeyB64));
        if(effect===1)continue;
        if(effect===0)throw Error(saveRoster?"roster_member_fingerprint_mismatch":"relay_key_fingerprint_mismatch");
        if(effect===4 && !saveRoster)throw Error("relay_key_bytes_mismatch");
        if(effect!==2)throw Error(saveRoster?"pins_json_fingerprint_conflict:"+address:"Key fingerprint conflict for "+address);
        pins[address]={...peer,address};
        changed=true;
      }
      saveRoster?.();
      if(changed)this.writeJson(join(this.dataDir,"pins.json"),pins);
    });
  }

  private savePin(peer: PinnedPeer): void {
    const pins = this.loadPins();
    const key = peer.address.toLowerCase();
    const existing = pins[key];
    if (existing && (existing.keyFingerprint!==peer.keyFingerprint || existing.publicKeyB64!==peer.publicKeyB64 || existing.address!==key)) {
      throw new Error(
        `Key fingerprint conflict for ${key}: pinned=${existing.keyFingerprint}, received=${peer.keyFingerprint}`,
      );
    }
    pins[key] = { ...peer, address: key };
    this.writeJson(join(this.dataDir, "pins.json"), pins);
  }

  // Retain only a per-store digest of the last validated bytes. A matching
  // file length, inode or timestamp is never proof of an unchanged inbox.
  // Decode afresh so that callers cannot mutate the next read through aliases.
  #checkedJournal?:string;
  private journalSnapshot(prior?:string) {
    const file=join(this.dataDir,"inbox.json");
    if(!existsSync(file))return {revision:"",rows:[] as JournalEntry[]};
    const bytes=readFileSync(file);
    const revision=createHash("sha256").update(bytes).digest("hex");
    if(this.#checkedJournal===revision && prior===revision)return {revision,rows:[] as JournalEntry[]};
    const rows=this.#checkedJournal===revision?JSON.parse(bytes.toString("utf8")) as JournalEntry[]:
      privateRows<JournalEntry>(bytes,"invalid_inbox_record");
    this.#checkedJournal=revision;
    return {revision,rows};
  }

  private readJournal() {return this.journalSnapshot().rows;}

  // A reconnect may omit unchanged bytes only for its own live enrollment.
  // Pin the view that actually projects the rows, even if another
  // process switches profiles and switches back before the next check.
  inboxChanges(prior?:string,expected?:InboxEnrollment) {
    const view=inboxView(this.loadConfig(),expected);
    const {revision,rows}=this.journalSnapshot(prior);
    return {revision,messages:this.projectInbox(rows,view)};
  }

  private projectInbox(rows:JournalEntry[],view:ReturnType<typeof inboxView>) {
    return rows.filter(view.visible).map(({_aimp_profile,...message})=>message);
  }

  inboxView() {return inboxView(this.loadConfig());}

  loadInbox(): DowngradedInboundMessage[] {
    return this.inboxChanges().messages;
  }

  appendInbox(msg:DowngradedInboundMessage,
    index?:(db:DatabaseSync,inbox:readonly DowngradedInboundMessage[])=>void,
    trust?:InboxTrust):boolean {
    return this.serialize(db=>{
      const view=this.inboxView(),all=this.readJournal();
      const inbox=this.projectInbox(all,view);
      if(!view.visible(msg))throw Error("inbox_identity_conflict");
      const created=this.appendVerified(msg,inbox,trust);
      if(created){
        all.push({...msg,_aimp_profile:view.tag});
        this.writeJson(join(this.dataDir,"inbox.json"),all);
      }
      if(db){
        this.allocateEvents(db,[msg],view);
        index?.(db,inbox);
      }
      return created;
    });
  }

  // Re-read the enrollment and sender pin under the same writer lock used
  // by profile changes. This never calls pinPeer recursively under SQLite.
  private requirePin(trust?:InboxTrust){
    if(!trust)return;
    const {peer,previous}=trust;
    const existing=this.loadPins()[peer.address];
    const decision=bloodNumber("inbox_trust",Number(trust.current()),Number(previous),Number(!!existing),
      Number(existing?.address===peer.address),Number(existing?.publicKeyB64===peer.publicKeyB64),
      Number(existing?.keyFingerprint===peer.keyFingerprint));
    if(decision===3)throw Error("enrollment_changed");
    if(decision===2)this.savePin(peer);
    else if(decision!==1)throw Error("inbox_pin_changed");
  }

  private appendVerified(msg:DowngradedInboundMessage,inbox:DowngradedInboundMessage[],trust?:InboxTrust):boolean{
    const rows=inbox.filter(m=>m.envelopeId===msg.envelopeId ||
      (m.fromAddress===msg.fromAddress && m.toAddress===msg.toAddress &&
       (m.outer.nonce===msg.outer.nonce || m.inner.id===msg.inner.id)));
    const first=rows[0];
    const verdict=bloodNumber("inbox_identity",rows.length,
      Number(first?.fromAddress===msg.fromAddress),Number(first?.toAddress===msg.toAddress),
      Number(first?.envelopeId===msg.envelopeId),Number(first?.outer.nonce===msg.outer.nonce),
      Number(first?.inner.id===msg.inner.id),Number(first?.outer.sig===msg.outer.sig),
      Number(first?.outer.payload_hash===msg.outer.payload_hash));
    if(verdict!==1 && verdict!==2)throw Error("inbox_identity_conflict");
    if(trust?.evidence && !collaborationEvidence(inbox,msg.outer,trust.evidence,false))throw Error("collab_evidence_conflict");
    this.requirePin(trust);
    if(verdict===2)return false;
    inbox.push(msg);
    return true;
  }

  loadApprovals(): StoredApprovalCard[] {
    const file=join(this.dataDir,"approvals.json");
    return existsSync(file)?privateRows<StoredApprovalCard>(readFileSync(file),"invalid_approval_record"):[];
  }

  saveApprovals(cards: StoredApprovalCard[]): void {
    this.editApprovals(() => ({cards}));
  }

  updateApprovals(change: (cards: StoredApprovalCard[]) => StoredApprovalCard): StoredApprovalCard {
    return this.editApprovals(cards => ({cards, result:change(cards)})).result;
  }

  private editApprovals<T extends {cards:StoredApprovalCard[]}>(change: (cards: StoredApprovalCard[]) => T): T {
    return this.serialize(() => {
      // The exclusive staging file protects mixed Node installations,
      // including writers without node:sqlite. Do not steal another
      // process's reservation or reuse an interrupted transaction.
      const file = join(this.dataDir, "approvals.json");
      const temp = file + ".writing";
      const fd = openSync(temp, "wx", 0o600);
      try {
        let next: T;
        try {
          next = change(this.loadApprovals());
          const text=JSON.stringify(next.cards,null,2)+"\n";
          privateRows(text,"invalid_approval_record");
          writeFileSync(fd,text);
          fsyncSync(fd);
        } finally { closeSync(fd); }
        renameSync(temp, file);
        return next;
      } catch (err) {
        rmSync(temp, {force:true});
        throw err;
      }
    });
  }

  loadEventSeq(): number {
    const file=join(this.dataDir,"event-cursor.json");
    if(!existsSync(file))return 0;
    try { return eventNumber(bloodText("event_checkpoint",24,readPrivateText(file,"invalid_event_sequence"))); }
    catch { throw Error("invalid_event_sequence"); }
  }

  saveEventSeq(seq: number): void {
    const next=eventSequenceValue(0,seq,this.loadEventSeq());
    this.writeJson(join(this.dataDir, "event-cursor.json"), { seq:next });
  }

  eventSequence(msg: DowngradedInboundMessage,expected:InboxEnrollment=this.inboxView()) {
    if (!trackingAvailable) {
      inboxView(this.loadConfig(),expected);
      const seq = eventSequenceValue(1,this.loadEventSeq());
      this.saveEventSeq(seq);
      return seq;
    }
    return this.eventSequences([msg],expected)[0]!;
  }

  // A reconnect can seed thousands of durable inbox entries. Bound each
  // writer transaction and the number of bound SQLite parameters.
  eventSequences(messages: readonly DowngradedInboundMessage[],expected:InboxEnrollment=this.inboxView()): number[] {
    if (!trackingAvailable) return messages.map(msg=>this.eventSequence(msg,expected));
    const result: number[] = [];
    for (let i=0;i<messages.length;i+=512) {
      const page=messages.slice(i,i+512);
      result.push(...locked(this.dataDir,db=>this.allocateEvents(db,page,expected)));
    }
    return result;
  }

  private allocateEvents(db: DatabaseSync, messages: readonly DowngradedInboundMessage[],expected:InboxEnrollment) {
    const cfg = this.loadConfig();
    inboxView(cfg,expected);
    const keys = messages.map(msg=>digest([cfg?.relayUrl,cfg?.deviceId,msg.fromAddress,msg.toAddress,msg.envelopeId]));
    const distinct = [...new Set(keys)];
    const stored = new Map(db.prepare("SELECT identity,seq FROM events WHERE identity IN ("+
      distinct.map(()=>"?").join(",")+")").all(...distinct).map(row=>[String(row.identity),row.seq]));
    // Null is reserved for missing rows. Corrupt SQLite values must never
    // become absent slots through JSON's non-finite number coercion.
    const known = distinct.map(key=>{
      if(!stored.has(key))return null;
      const seq=stored.get(key);
      return typeof seq==="number" && Number.isFinite(seq) ? seq : -1;
    });
    const allocate = stored.size!==distinct.length;
    const high = allocate ? db.prepare("SELECT MAX(seq) AS n FROM events").get()?.n ?? 0 : 0;
    const response = bloodText("event_batch",12288,JSON.stringify(known),
      bloodReal(typeof high==="number"?high:NaN),bloodReal(allocate?this.loadEventSeq():0));
    if(response==="!")throw Error("invalid_event_sequence");
    const plan:{ids:number[];write:number[];checkpoint:number}=JSON.parse(response);
    if(plan.ids.length!==distinct.length || plan.write.length!==distinct.length-stored.size)throw Error("invalid_event_sequence");
    if(plan.write.length){
      const insert=db.prepare("INSERT INTO events(identity,seq) VALUES(?,?)");
      for(const i of plan.write)insert.run(distinct[i]!,plan.ids[i]!);
      this.saveEventSeq(plan.checkpoint);
    }
    const assigned = new Map(distinct.map((key,i)=>[key,plan.ids[i]!]));
    return keys.map(key=>assigned.get(key)!);
  }
}
