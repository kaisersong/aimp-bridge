#!/usr/bin/env node
import { nativePath } from "./blood-native.ts";
import metadata from "../package.json" with { type: "json" };
import { privateRecord } from "./private-record.ts";
import { pinOwner,watchEnrollment } from "./cli-enroll.ts";
import { approvalSchema,commandCatalog,randomHex } from "@aimp-relay/protocol";
import { formatInboxEntry } from "./inbox-format.ts";
import { submitText, waitMillis } from "./reply-send.ts";
import { readReply } from "./reply-reader.ts";
import { trackingAvailable } from "./reply-store.ts";
import { textThread } from "./reply-wire.ts";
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

import { capabilities, enterBridge, messageMode, mcpProfile,promptMode } from "./cli-options.ts";

async function main(): Promise<void> {
  const entry=enterBridge(process.argv.slice(2));
  if("early" in entry) {
    switch(entry.early){
      case "version":return console.log(metadata.version);
      case "capabilities":return console.log(JSON.stringify(capabilities(trackingAvailable,process.platform==="darwin")));
      case "files":return fileCli(process.argv.slice(3));
      case "preflight":return preflightCli(process.argv.slice(3));
      case "help":return console.log(commandCatalog.help);
    }
    throw Error("invalid_cli_plan");
  }
  const {cmd,flags,positional,plan}=entry;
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
    const path = nativePath();
    if (flags.json) console.log(JSON.stringify({version:metadata.version, available:!!path, path}));
    else if (path) console.log(path);
    else throw Error("native_unavailable");
    return;
  }
  if(entry.local)throw Error("invalid_cli_context");
  const store = new BridgeStore(flags["data-dir"]);
  const client = new AimpBridgeClient(store);

  if (cmd === "attachments") return attachmentCommand(client,positional,flags);
  if (cmd === "device-email") return console.log(JSON.stringify(await deviceEmail(client,positional,flags)));
  if (cmd === "owner-verify-email") {
    const current=pinOwner(store);
    return verifyEmailCli(store.requireOwnerCredentials(),current);
  }
  if (cmd === "joint") return jointCli(client,positional,flags);
  if (cmd === "collab") return collab(client, positional, flags);
  if (cmd === "owner") return owner(client, positional, flags);
  if (cmd === "wake") return wakeCli(client,positional,flags);
  if (cmd === "hook") return console.log(JSON.stringify(await nativeHook(client,positional,flags)));
  if (cmd === "rules") return rules(client, positional, flags);
  if (cmd === "service") return service(client,positional[0],flags);
  if (cmd === "auto-reply") return autoReply(client, flags);
  if (cmd === "init") {
    const kp = await client.initKeyPair(plan===2);
    console.log(JSON.stringify({ status: "initialized", dataDir: store.dataDir, keyFingerprint: kp.keyFingerprint }, null, 2));
    return;
  }

  if (cmd === "owner-register") {
    const handle = flags.handle ?? positional[0];
    const email = flags.email;
    if (!handle || !email) throw new Error("Usage: aimp-bridge owner-register --handle <handle> --email <email> [--invite-code <code>] [--relay <url>]");
    const relayUrl = resolveRelayUrl(flags.relay);
    if(!promptMode(cmd,!!process.stdin.isTTY)) throw new Error("请在交互终端完成邮箱验证");
    const current=pinOwner(store);
    const challenge_id=await client.requestEmailCode(handle,email,relayUrl,flags["invite-code"]);
    const email_code=await promptEmailCode(handle);
    if(!current()) throw Error("enrollment_changed");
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
    const current=pinOwner(store);
    const relayUrl = resolveRelayUrl(flags.relay, store.loadOwnerCredentials()?.relayUrl);
    const meta = await client.getLinkRequest(userCode, relayUrl);
    let expectedFp = flags.fingerprint?.trim();

    const mode=promptMode(cmd,!!(process.stdin.isTTY && process.stdout.isTTY),false,!!expectedFp);
    if (mode!==2) {
      if (mode!==1) {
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

    if(!current())throw Error("enrollment_changed");
    if(!expectedFp || meta.key_fingerprint!==expectedFp.trim())throw Error("fingerprint_mismatch");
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
    if(plan===2) await client.initKeyPair(false);
    const relayUrl = resolveRelayUrl(flags.relay, store.loadConfig()?.relayUrl);
    const agentName = flags.agent ?? flags.name ?? "agent";
    const runtime = flags.runtime ?? "aimp-bridge";
    const config=await watchEnrollment(client,relayUrl,{agentName,requestedHandle:flags.handle,runtime},
      Number(flags.timeout??"120000"),start=>{
        console.log(JSON.stringify(start,null,2));
        console.error(`Open ${start.verification_url_complete} or run 'aimp-bridge owner-approve ${start.user_code}' after verifying fingerprint ${start.key_fingerprint}`);
      });
    return console.log(JSON.stringify({status:"enrolled",config},null,2));
  }

  if (cmd === "permissions") {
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
    const mode = messageMode(flags,positional.length);
    if (mode === "read_only") {
      // 0.7.0: CLI 发送同样受本地只读模式硬拦截，先于任何参数解析、签名与网络请求
      console.error(JSON.stringify({ error: "read_only_mode", message: "bridge started with --read-only; send is disabled and no outbound request was made." }));
      process.exitCode = 3;
      return;
    }
    const to = flags.to ?? positional[0];
    const body = flags.body ?? positional[flags.to===undefined?1:0];
    if (!to || !body) throw new Error("Usage: aimp-bridge send <address> --body <text> [--relay <url>]");
    const act = flags.act ?? "chat";
    if (mode==="invalid" || !textThread(flags.thread??"default",body)) throw Error("invalid_send_parameters");
    const track = mode === "tracked";
    if (track || mode==="linked") {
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
    if (messageMode(flags,positional.length,true)!=="wait")
      throw Error("Usage: aimp-bridge wait WAIT_ID [--timeout SEC]");
    const timeoutMs=waitMillis(flags.timeout===undefined ? undefined : Number(flags.timeout),"cli-status");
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
    const approvalObject = privateRecord<ApprovalObject>(rawJson,"invalid_approval_object");
    const card = await draftApprovalCard(store, { approvalObject });
    console.log(JSON.stringify(card, null, 2));
    return;
  }

  if (cmd === "approve") {
    const approvalId = positional[0] ?? flags.id;
    if (!approvalId) throw new Error("Usage: aimp-bridge approve <approval-id>");

    const isInteractiveTty = Boolean(process.stdin.isTTY && process.stdout.isTTY);
    if (!promptMode(cmd,isInteractiveTty)) {
      throw new NonInteractiveTtyError();
    }

    const card = store.loadApprovals().find((c) => c.id === approvalId);
    if (!card) throw new Error(`Approval card not found: ${approvalId}`);

    console.log("=== AIMP LOCAL APPROVAL CARD ===");
    console.log(JSON.stringify(card, null, 2));
    const rl = createInterface({ input: process.stdin, output: process.stdout });
    const answer = (await rl.question(`Type the first ${approvalSchema.confirmationDigits} chars of object_hash (${card.objectHash.slice(0,approvalSchema.confirmationDigits)}) to confirm: `)).trim();
    rl.close();

    const confirmed = answer === card.objectHash.slice(0,approvalSchema.confirmationDigits);
    const result = await consumeApprovalCard(store, approvalId, {
      isInteractiveTty: true,
      confirmedByHuman: confirmed,
      displayedCard: card,
    });
    console.log(JSON.stringify(result, null, 2));
    return;
  }

  if (cmd === "mcp") {
    const profile = mcpProfile(flags,positional.length);
    const readOnly = flags["read-only"] === "true";
    if (profile==="desktop") {
      if (!isDesktopApp(flags.desktop)) throw Error("desktop_unknown_app");
      startMcpStdioServer(store,{desktop:flags.desktop,enableWs:false,readOnly});
      return;
    }
    if (profile==="files") {
      startMcpStdioServer(store, {files:true, enableWs:false, readOnly});
      return;
    }
    if (profile==="joint") {
      startMcpStdioServer(store,{enableWs:false,joint:new JointSession(client,flags.joint!),readOnly});
      return;
    }
    const relayOverride = flags.relay ? resolveRelayUrl(flags.relay) : undefined;
    if (relayOverride) {
      process.env.AIMP_RELAY_URL = relayOverride;
    }
    const enableWs = flags["no-ws"] !== "true";
    if (profile === "http") {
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

  throw Error("invalid_cli_plan");
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
