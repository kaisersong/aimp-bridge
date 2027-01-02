import { createHash } from "node:crypto";
import { bloodNumber } from "@aimp-relay/protocol";
import type { PinnedPeer } from "./store.ts";
import type { AimpBridgeClient } from "./client.ts";

type Device = Awaited<ReturnType<AimpBridgeClient["resolveAddress"]>>["devices"][number];
type Query =
  | {action:"inbox"; expected:string}
  | {action:"reply"; pin?:PinnedPeer; expected?:string}
  | {action:"service"; pin:PinnedPeer | undefined; expected:string}
  | {action:"participant"; pin?:PinnedPeer}
  | {action:"file"; deviceId:string; key:string; expected:string};

export function directoryFingerprint(key: unknown) {
  if (typeof key !== "string" || key.length !== 44) return;
  const raw = Buffer.from(key, "base64");
  if (raw.length !== 32 || raw.toString("base64") !== key) return;
  return "SHA256:" + createHash("sha256").update(raw).digest("base64");
}

/** Only public directory material and a local peer binding enter Blood.
 * Read the exact byte snapshot it selected from, then recompute the
 * fingerprint using the platform's native crypto before trusting the row. */
export function selectDevice(record:unknown, peer:string, query:Query): Device | undefined {
  try {
    const input = JSON.stringify({record, peer, ...query});
    const index = bloodNumber("directory_device", input);
    if (!index) return;
    const snapshot = JSON.parse(input) as {record:{devices:Device[]}};
    const row = snapshot.record.devices[index-1];
    if (row && directoryFingerprint(row.public_key_b64) === row.key_fingerprint) return row;
  } catch {
    // Oversized, malformed or ambiguous snapshots cannot grant access.
  }
}
