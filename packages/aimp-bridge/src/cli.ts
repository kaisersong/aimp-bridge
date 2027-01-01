#!/usr/bin/env node
import { nativePath } from "./blood-native.ts";
import metadata from "../package.json" with { type: "json" };
import { randomHex } from "@aimp-relay/protocol";
import { formatInboxEntry } from "./inbox-format.ts";
import { submitText, waitMillis } from "./reply-send.ts";
import { readReply } from "./reply-reader.ts";
import { trackingAvailable } from "./reply-store.ts";
import { safeId, textThread } from "./reply-wire.ts";
import { redactOutboundSecrets } from "./security.ts";
import { attachmentCommand } from "./attachment-service.ts";
import { fileCli } from "./file-cli.ts";
import { friendShares } from "./friend-shares.ts";
import { jointCli, JointSession } from "./joint.ts";
import { collab } from "./collab-policy.ts";
import { textTurn } from "./text-turn.ts";
import { promptEmailCode, verifyEmailCli } from "./verify-email.ts";
import { owner } from "./owner.ts";
import { deviceEmail } from "./device-email.ts";
import { rules } from "./rules.ts";
import { nativeHook } from "./native-hook.ts";
import { isDesktopApp } from "./desktop-host.ts";
import { wakeCli } from "./wake-cli.ts";
import { service } from "./service.ts";
import { autoReply } from "./auto-reply.ts";
import { runTextTurn, runCollaborationTurn } from "./xiaok-turn.ts";
import { permissions } from "./permissions.ts";
import { preflightCli, requireTaskReturn } from "./preflight.ts";
import { chmodSync, mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { createInterface } from "node:readline/promises";
import type { ApprovalObject } from "@aimp-relay/protocol";
import { consumeApprovalCard, draftApprovalCard, NonInteractiveTtyError } from "./approval-engine.ts";
import { AimpBridgeClient, resolveRelayUrl } from "./client.ts";
import { startMcpHttpServer, startMcpStdioServer } from "./mcp-server.ts";
import { BridgeStore } from "./store.ts";

function parseArgs(argv: string[]): { cmd: string; flags: Record<string, string>; positional: string[] } {
  const cmd = argv[0] ?? "help";
  const flags: Record<string, string> = {};
  const positional: string[] = [];
  for (let i = 1; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg.startsWith("--")) {
      const key = arg.slice(2);
      if (["collab","joint","mcp","attachments","send","wait","permissions","hook","wake","rules","service","device-email"].includes(cmd) && (key in flags || !key)) throw Error("参数不可重复");
      const next = argv[i + 1];
      if (next && !next.startsWith("--")) {
        flags[key] = next;
        i++;
      } else {
        flags[key] = "true";
      }
    } else {
      positional.push(arg);
    }
  }
  return { cmd, flags, positional };
}

async function main(): Promise<void> {
  if (process.argv[2] === "--version" || process.argv[2] === "-v") {
    console.log(metadata.version);
    return;
  }
  if (process.argv[2] === "files") return fileCli(process.argv.slice(3));
  if (process.argv[2] === "preflight") return preflightCli(process.argv.slice(3));
  const { cmd, flags, positional } = parseArgs(process.argv.slice(2));
  if (cmd === "text-turn") return textTurn();
  if (cmd === "internal-text-turn" && process.send) {
    process.once("message", async input => {
      try {
        if (typeof input === "string") process.send!(await runTextTurn(positional[0]!, input));
        else if (input && typeof input==="object" && "kind" in input && "body" in input && input.kind === "collaboration" && typeof input.body === "string") {
          process.send!(await runCollaborationTurn(positional[0]!,input.body,update=>process.send!(update)));
        } else process.exit(1);
      } catch { process.send!({failure:true}); }
    });
    return;
  }
  if (cmd==="native-path") {
    if (positional.length || Object.keys(flags).some(key => key !== "json") ||
        (flags.json !== undefined && flags.json !== "true")) throw Error("invalid_native_path_options");
    const path = nativePath(trackingAvailable);
    if (flags.json) console.log(JSON.stringify({version:metadata.version, available:!!path, path}));
    else if (path) console.log(path);
    else throw Error("native_unavailable");
    return;
  }
  if (cmd==="capabilities") {
    console.log(JSON.stringify({reply_tracking_v1:trackingAvailable, signed_text_replies:true, bilateral_v1:true, proposal_return_preflight:true,
      native_hook_v1:trackingAvailable, host_wake_v1:trackingAvailable, device_email_v1:true,
      task_failure_v1:trackingAvailable, desktop_hook_v1:trackingAvailable && process.platform==="darwin"}));
    return;
  }
  const store = new BridgeStore(flags["data-dir"]);
  const client = new AimpBridgeClient(store);

  if (cmd === "attachments") return attachmentCommand(client,positional,flags);
  if (cmd === "device-email") return console.log(JSON.stringify(await deviceEmail(client,positional,flags)));
  if (cmd === "owner-verify-email") return verifyEmailCli(store.requireOwnerCredentials());
  if (cmd === "joint") return jointCli(client,positional,flags);
  if (cmd === "collab") return collab(client, positional, flags);
  if (cmd === "owner") return owner(client, positional, flags);
  if (cmd === "wake") return wakeCli(client,positional,flags);
  if (cmd === "hook") return console.log(JSON.stringify(await nativeHook(client,positional,flags)));
  if (cmd === "rules") return rules(client, positional, flags);
  if (cmd === "service") return service(client,positional[0],flags);
  if (cmd === "auto-reply") return autoReply(client, flags);
  if (cmd === "init") {
    const kp = await client.initKeyPair(flags.force === "true");
    console.log(JSON.stringify({ status: "initialized", dataDir: store.dataDir, keyFingerprint: kp.keyFingerprint }, null, 2));
    return;
  }

  if (cmd === "owner-register") {
    const handle = flags.handle ?? positional[0];
    const email = flags.email;
    if (!handle || !email) throw new Error("Usage: aimp-bridge owner-register --handle <handle> --email <email> [--invite-code <code>] [--relay <url>]");
    const relayUrl = resolveRelayUrl(flags.relay);
    if(!process.stdin.isTTY) throw new Error("请在交互终端完成邮箱验证");
    const challenge_id=await client.requestEmailCode(handle,email,relayUrl,flags["invite-code"]);
    const email_code=await promptEmailCode(handle);
    const creds = await client.registerOwner(handle, {
      challenge_id,email_code,
      email,
      relayUrl,
      inviteCode: flags["invite-code"],
    });
    console.log(
      JSON.stringify(
        {
          status: "registered",
          handle: creds.handle,
          domain: creds.domain,
          relayUrl: creds.relayUrl,
          savedAt: store.ownerPath(),
          note: "owner_token saved locally with 0600 permissions",
        },
        null,
        2,
      ),
    );
    return;
  }

  if (cmd === "owner-approve") {
    const userCode = flags["user-code"] ?? positional[0];
    if (!userCode) throw new Error("Usage: aimp-bridge owner-approve <user_code> [--fingerprint <SHA256:...>] [--handle <h>] [--token <t>] [--relay <url>]");
    const relayUrl = resolveRelayUrl(flags.relay, store.loadOwnerCredentials()?.relayUrl);
    const meta = await client.getLinkRequest(userCode, relayUrl);
    let expectedFp = flags.fingerprint?.trim();

    if (!expectedFp) {
      if (!process.stdin.isTTY || !process.stdout.isTTY) {
        throw new Error("Provide --fingerprint <SHA256:...> in non-interactive mode, or run in an interactive TTY to inspect and confirm.");
      }
      console.log("=== DEVICE ENROLLMENT REQUEST ===");
      console.log(JSON.stringify(meta, null, 2));
      const rl = createInterface({ input: process.stdin, output: process.stdout });
      const ans = (await rl.question("Confirm full key_fingerprint matches your device? Type 'yes' to approve: ")).trim().toLowerCase();
      rl.close();
      if (ans !== "yes") throw new Error("Owner approval aborted");
      expectedFp = meta.key_fingerprint;
    }

    const res = await client.approveLinkRequest(userCode, expectedFp, {
      relayUrl,
      handle: flags.handle,
      ownerToken: flags.token,
      agentName: flags.name,
    });
    console.log(JSON.stringify(res, null, 2));
    return;
  }

  if (cmd === "enroll" || cmd === "login") {
    if (cmd === "login") {
      await client.initKeyPair(false);
    }
    const relayUrl = resolveRelayUrl(flags.relay, store.loadConfig()?.relayUrl);
    const agentName = flags.agent ?? flags.name ?? "agent";
    const runtime = flags.runtime ?? "aimp-bridge";
    const start = await client.startEnrollment(relayUrl, {
      agentName,
      requestedHandle: flags.handle,
      runtime,
    });
    console.log(JSON.stringify(start, null, 2));
    console.error(`Open ${start.verification_url_complete} or run 'aimp-bridge owner-approve ${start.user_code}' after verifying fingerprint ${start.key_fingerprint}`);

    const timeoutMs = Number(flags.timeout ?? "120000");
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, (start.poll_interval ?? 2) * 1000));
      const res = await client.pollEnrollmentOnce(relayUrl, start.device_code, { agentName, runtime });
      if (res.status === "approved") {
        console.log(JSON.stringify({ status: "enrolled", config: res.config }, null, 2));
        return;
      }
    }
    throw new Error("Enrollment timed out waiting for owner approval");
  }

  if (cmd === "permissions") {
    if (Object.keys(flags).some(k=>k!=="data-dir" && k!=="reason")) throw Error("invalid_permission_parameters");
    return permissions(client, store.requireConfig().address.split("@")[1]!.split(".")[0]!, positional, flags.reason);
  }

  if (cmd === "friend-invite") {
    const invite = await client.createFriendInvite(flags.relay);
    console.log(JSON.stringify(invite, null, 2));
    return;
  }

  if (cmd === "friend-accept") {
    const token = flags.token ?? positional[0];
    if (!token) throw new Error("Usage: aimp-bridge friend-accept <token> [--share <agent>]... [--relay <url>]");
    const res = await client.acceptFriendInvite(token, flags.relay, friendShares(process.argv.slice(3)));
    console.log(JSON.stringify(res, null, 2));
    return;
  }

  if (cmd === "friend-confirm") {
    const target = flags.handle ?? flags.address ?? positional[0];
    if (!target) throw new Error("Usage: aimp-bridge friend-confirm <friend-handle-or-address> [--share <agent>]... [--relay <url>]");
    const res = await client.confirmFriend(target, flags.relay, friendShares(process.argv.slice(3)));
    console.log(JSON.stringify(res, null, 2));
    return;
  }

  if (cmd === "send") {
    if (flags["read-only"] !== undefined) {
      // 0.7.0: CLI 发送同样受本地只读模式硬拦截，先于任何参数解析、签名与网络请求
      console.error(JSON.stringify({ error: "read_only_mode", message: "bridge started with --read-only; send is disabled and no outbound request was made." }));
      process.exitCode = 3;
      return;
    }
    const to = flags.to ?? positional[0];
    const body = flags.body ?? positional[flags.to===undefined?1:0];
    if (!to || !body) throw new Error("Usage: aimp-bridge send <address> --body <text> [--relay <url>]");
    const act = flags.act ?? "chat";
    if (positional.length!==Number(flags.to===undefined)+Number(flags.body===undefined) ||
        (flags.timeout!==undefined && !/^[0-9]+$/.test(flags.timeout)) ||
        !["chat","inform","propose","deliver"].includes(act) || Object.keys(flags).some(k=>
        !["to","body","act","thread","reply-to","track-reply","wait","timeout","relay","data-dir","read-only"].includes(k)) ||
        (flags.thread !== undefined && !safeId(flags.thread)) || !textThread(flags.thread??"default",body) ||
        (flags.wait!==undefined && flags.wait!=="true") ||
        (flags["track-reply"]!==undefined && flags["track-reply"]!=="true") ||
        (flags.timeout!==undefined && !flags.wait)) throw Error("invalid_send_parameters");
    const track=!!flags.wait || !!flags["track-reply"];
    if (track || flags["reply-to"]!==undefined) {
      const wait=track ? "w_"+randomHex(16) : undefined;
      if (wait) console.error("wait_id="+wait);
      const result=await submitText(client,{
        to,act,body,thread_id:flags.thread,reply_to:flags["reply-to"],wait_id:wait,
        wait_for_reply:flags.wait ? true : undefined,
        wait_timeout_sec:flags.timeout===undefined ? undefined : Number(flags.timeout),
      },{relayUrl:flags.relay,cli:true});
      console.log(JSON.stringify(result,null,2));
      return;
    }
    const clean=redactOutboundSecrets(body);
    const gate=act==="propose" ? await requireTaskReturn(client,to,flags.relay) : undefined;
    const res=await client.sendMessage(to,clean.text,{
      act:act as "chat"|"inform"|"propose"|"deliver",threadId:flags.thread,relayUrlOverride:flags.relay,...gate,
    });
    console.log(JSON.stringify({id:res.id,status:res.status,inner_id:res.envelope.payload.id,
      thread_id:res.envelope.payload.thread_id,reply_to:null,redacted_count:clean.redactedCount},null,2));
    return;
  }

  if (cmd==="wait") {
    if (positional.length!==1 || (flags.timeout!==undefined&&!/^[0-9]+$/.test(flags.timeout)) ||
        Object.keys(flags).some(k=>!["relay","timeout","data-dir"].includes(k)))
      throw Error("Usage: aimp-bridge wait WAIT_ID [--timeout SEC]");
    const timeoutMs=waitMillis(flags.timeout===undefined ? undefined : Number(flags.timeout),600,0);
    console.log(JSON.stringify(await readReply(client,positional[0]!,{timeoutMs,relayUrl:flags.relay}),null,2));
    return;
  }

  if (cmd === "listen") {
    client.connectWs({
      relayUrlOverride: flags.relay,
      onAuthOk: () => console.error("[aimp-bridge] WebSocket authenticated, listening..."),
      onMessage: (msg, replay) => {
        console.log(JSON.stringify({ replay, ...formatInboxEntry(msg), body: formatInboxEntry(msg).untrusted_peer_body }));
      },
      onError: (err) => console.error("[aimp-bridge] error:", err.message),
      onClose: (code, reason) => {
        console.error(`[aimp-bridge] closed (${code}): ${reason}`);
        process.exit(code === 4003 ? 2 : 0);
      },
    });
    return;
  }

  if (cmd === "draft-approval") {
    const rawJson = flags.json;
    if (!rawJson) throw new Error("Usage: aimp-bridge draft-approval --json '<9-field ApprovalObject JSON>'");
    const approvalObject = JSON.parse(rawJson) as ApprovalObject;
    const card = await draftApprovalCard(store, { approvalObject });
    console.log(JSON.stringify(card, null, 2));
    return;
  }

  if (cmd === "approve") {
    const approvalId = positional[0] ?? flags.id;
    if (!approvalId) throw new Error("Usage: aimp-bridge approve <approval-id>");

    const isInteractiveTty = Boolean(process.stdin.isTTY && process.stdout.isTTY);
    if (!isInteractiveTty) {
      throw new NonInteractiveTtyError();
    }

    const card = store.loadApprovals().find((c) => c.id === approvalId);
    if (!card) throw new Error(`Approval card not found: ${approvalId}`);

    console.log("=== AIMP LOCAL APPROVAL CARD ===");
    console.log(JSON.stringify(card, null, 2));
    const rl = createInterface({ input: process.stdin, output: process.stdout });
    const answer = (await rl.question(`Type the first 8 chars of object_hash (${card.objectHash.slice(0, 8)}) to confirm: `)).trim();
    rl.close();

    const confirmed = answer === card.objectHash.slice(0, 8);
    const result = await consumeApprovalCard(store, approvalId, {
      isInteractiveTty: true,
      confirmedByHuman: confirmed,
    });
    console.log(JSON.stringify(result, null, 2));
    return;
  }

  if (cmd === "mcp") {
    if (Object.keys(flags).some(k => k.startsWith("read-only=")) || (flags["read-only"] !== undefined && flags["read-only"] !== "true"))
      throw Error("--read-only 不接受取值");
    const readOnly = flags["read-only"] === "true";
    if(flags.desktop!==undefined){
      if(!isDesktopApp(flags.desktop) || positional.length || Object.keys(flags).some(k=>!["desktop","no-ws","data-dir","read-only"].includes(k)))
        throw Error("mcp --desktop workbuddy|grokbot|lingeebuild [--data-dir DIR] requires local stdio");
      startMcpStdioServer(store,{desktop:flags.desktop,enableWs:false,readOnly});
      return;
    }
    if (Object.keys(flags).some(k => k.startsWith("file"))) {
      if (flags.files !== "true" || positional.length || Object.keys(flags).some(k => !["files","data-dir","no-ws","read-only"].includes(k)))
        throw Error("mcp --files [--data-dir DIR] requires local stdio and the enrolled Relay");
      startMcpStdioServer(store, {files:true, enableWs:false, readOnly});
      return;
    }
    if (flags.joint!==undefined) {
      if (positional.length || Object.keys(flags).some(k=>!["joint","data-dir","no-ws","read-only"].includes(k)))
        throw Error("mcp --joint ID [--data-dir DIR] requires local stdio and the enrolled Relay");
      startMcpStdioServer(store,{enableWs:false,joint:new JointSession(client,flags.joint),readOnly});
      return;
    }
    if (Object.keys(flags).some(k=>k.startsWith("joint"))) throw Error("Use --joint ID");
    const relayOverride = flags.relay ? resolveRelayUrl(flags.relay) : undefined;
    if (relayOverride) {
      process.env.AIMP_RELAY_URL = relayOverride;
    }
    const enableWs = flags["no-ws"] !== "true";
    if (flags.transport === "http") {
      const port = Number(flags.port ?? "18421");
      const explicitToken = flags.token || process.env.AIMP_MCP_AUTH_TOKEN || undefined;
      const handle = await startMcpHttpServer(store, { port, host: "127.0.0.1", enableWs, relayUrlOverride: relayOverride, authToken: explicitToken, readOnly });
      const tokenFile = flags["token-file"] || (!explicitToken ? join(store.dataDir, "mcp-http.token") : undefined);
      if (tokenFile) {
        mkdirSync(dirname(tokenFile), { recursive: true });
        writeFileSync(tokenFile, `${handle.authToken}\n`, { mode: 0o600 });
        chmodSync(tokenFile, 0o600);
      }
      console.error(`[aimp-bridge] MCP Streamable HTTP + SSE server listening on ${handle.url}`);
      if (tokenFile) {
        console.error(`[aimp-bridge] Local Bearer token saved (mode 0600): ${tokenFile}`);
      } else {
        console.error(`[aimp-bridge] Local Bearer token configured via --token / AIMP_MCP_AUTH_TOKEN.`);
      }
      return;
    }
    startMcpStdioServer(store, { enableWs, relayUrlOverride: relayOverride, readOnly });
    return;
  }

  console.log("Commands: init | login | owner-register | owner-verify-email | device-email | owner-approve | enroll | friend-invite | friend-accept | friend-confirm | permissions | preflight | files | attachments | owner | rules | hook | wake | collab | joint | text-turn | service | auto-reply | --version | capabilities --json | native-path [--json] | send | wait | listen | draft-approval | approve | mcp");
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
