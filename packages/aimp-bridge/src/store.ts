import { existsSync, mkdirSync, readFileSync, writeFileSync, renameSync, rmSync, openSync, fsyncSync, closeSync } from "node:fs";
import { randomUUID } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import { locked, digest, trackingAvailable } from "./reply-store.ts";
import { homedir } from "node:os";
import { join } from "node:path";
import type {
  ApprovalObject,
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
    return JSON.parse(readFileSync(filePath, "utf8")) as T;
  }

  private writeJson(filePath: string, data: unknown, mode = 0o600): void {
    const temp = filePath + "." + randomUUID() + ".tmp";
    try {
      const fd = openSync(temp, "wx", mode);
      try {
        writeFileSync(fd, JSON.stringify(data, null, 2) + "\n");
        fsyncSync(fd);
      } finally { closeSync(fd); }
      renameSync(temp, filePath);
    } finally {
      rmSync(temp, {force:true});
    }
  }

  private serialize<T>(work: () => T) {
    return trackingAvailable ? locked(this.dataDir, work) : work();
  }

  keyPath(): string {
    return join(this.keysDir, "device.key.json");
  }

  ownerPath(): string {
    return join(this.keysDir, "owner.key.json");
  }

  saveKeyPair(kp: SerializedKeyPair): void {
    this.writeJson(this.keyPath(), kp, 0o600);
  }

  loadKeyPair(): SerializedKeyPair | null {
    return this.readJson<SerializedKeyPair | null>(this.keyPath(), null);
  }

  requireKeyPair(): SerializedKeyPair {
    const kp = this.loadKeyPair();
    if (!kp) throw new Error(`No device keypair found in ${this.dataDir}. Run 'aimp-bridge init' first.`);
    return kp;
  }

  saveOwnerCredentials(creds: OwnerCredentials): void {
    this.writeJson(this.ownerPath(), creds, 0o600);
  }

  loadOwnerCredentials(): OwnerCredentials | null {
    return this.readJson<OwnerCredentials | null>(this.ownerPath(), null);
  }

  requireOwnerCredentials(): OwnerCredentials {
    const creds = this.loadOwnerCredentials();
    if (!creds) throw new Error(`No owner credentials found in ${this.dataDir}. Run 'aimp-bridge owner-register --handle <handle>' first.`);
    return creds;
  }

  saveConfig(cfg: BridgeConfig): void {
    this.writeJson(join(this.dataDir, "config.json"), cfg);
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
    return this.readJson<Record<string, PinnedPeer>>(join(this.dataDir, "pins.json"), {});
  }

  pinPeer(peer: PinnedPeer): void {
    this.serialize(() => this.savePin(peer));
  }

  private savePin(peer: PinnedPeer): void {
    const pins = this.loadPins();
    const key = peer.address.toLowerCase();
    const existing = pins[key];
    if (existing && existing.keyFingerprint !== peer.keyFingerprint) {
      throw new Error(
        `Key fingerprint conflict for ${key}: pinned=${existing.keyFingerprint}, received=${peer.keyFingerprint}`,
      );
    }
    pins[key] = { ...peer, address: key };
    this.writeJson(join(this.dataDir, "pins.json"), pins);
  }

  loadInbox(): DowngradedInboundMessage[] {
    return this.readJson<DowngradedInboundMessage[]>(join(this.dataDir, "inbox.json"), []);
  }

  appendInbox(msg: DowngradedInboundMessage,
    index?: (db: DatabaseSync, inbox: readonly DowngradedInboundMessage[]) => void): boolean {
    if (!trackingAvailable) return this.appendVerified(msg, this.loadInbox());
    return locked(this.dataDir, db => {
      const inbox = this.loadInbox();
      const created = this.appendVerified(msg, inbox);
      this.allocateEvent(db, msg);
      index?.(db, inbox);
      return created;
    });
  }

  private appendVerified(msg: DowngradedInboundMessage, inbox: DowngradedInboundMessage[]): boolean {
    const dup = inbox.find(
      (m) => m.fromAddress === msg.fromAddress && m.toAddress === msg.toAddress &&
        (m.outer.nonce === msg.outer.nonce || m.inner.id === msg.inner.id),
    );
    if (dup) {
      if (dup.outer.sig !== msg.outer.sig || dup.outer.payload_hash !== msg.outer.payload_hash ||
          dup.envelopeId !== msg.envelopeId || dup.inner.id !== msg.inner.id) throw Error("inbox_identity_conflict");
      return false;
    }
    inbox.push(msg);
    this.writeJson(join(this.dataDir, "inbox.json"), inbox);
    return true;
  }

  loadApprovals(): StoredApprovalCard[] {
    return this.readJson<StoredApprovalCard[]>(join(this.dataDir, "approvals.json"), []);
  }

  saveApprovals(cards: StoredApprovalCard[]): void {
    this.writeJson(join(this.dataDir, "approvals.json"), cards);
  }

  loadEventSeq(): number {
    const data = this.readJson<{ seq?: number }>(join(this.dataDir, "event-cursor.json"), {});
    return typeof data.seq === "number" && Number.isInteger(data.seq) && data.seq >= 0 ? data.seq : 0;
  }

  saveEventSeq(seq: number): void {
    this.writeJson(join(this.dataDir, "event-cursor.json"), { seq });
  }

  eventSequence(msg: DowngradedInboundMessage) {
    if (!trackingAvailable) {
      const seq = this.loadEventSeq() + 1;
      this.saveEventSeq(seq);
      return seq;
    }
    return locked(this.dataDir, db => this.allocateEvent(db,msg));
  }

  private allocateEvent(db:DatabaseSync,msg:DowngradedInboundMessage){
      const cfg=this.loadConfig();
      const key = digest([cfg?.relayUrl,cfg?.deviceId,msg.fromAddress,msg.toAddress,msg.envelopeId]);
      const old = db.prepare("SELECT seq FROM events WHERE identity=?").get(key);
      if (old) return Number(old.seq);
      const max = db.prepare("SELECT MAX(seq) AS n FROM events").get();
      const seq = Math.max(Number(max?.n ?? 0), this.loadEventSeq()) + 1;
      db.prepare("INSERT INTO events VALUES(?,?)").run(key, seq);
      this.saveEventSeq(seq);
      return seq;
  }
}
