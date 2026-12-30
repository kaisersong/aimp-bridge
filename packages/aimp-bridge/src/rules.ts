import { randomUUID } from "node:crypto";
import { existsSync, readFileSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { isSameOwner, normalizeFederatedAddress, parseFederatedAddress } from "@aimp-relay/protocol";
import type { AimpBridgeClient, FriendDirectory } from "./client.ts";
import { confirmLocal } from "./confirm-local.ts";
import { trackingAvailable } from "./reply-store.ts";
import { validateAimpWebhook } from "./dispatch.ts";
import type { ServicePolicy } from "./service.ts";
import type { BridgeConfig } from "./store.ts";
import { bindDesktop, validDesktop, isDesktopApp, type DesktopBinding } from "./desktop-host.ts";
import { readReply } from "./reply-reader.ts";
import { access as checkAccess, trackingScope } from "./reply-access.ts";

export type Rule = {
  from: string;
  id: string;
  since: number;
  enabled: boolean;
  target: "xiaok" | "codex" | "webhook" | "hook";
  keyword?: string;
  ownerLink?: string;
  url?: string;
  secret?: string;
  desktop?: DesktopBinding;
};

// Compare the exact pair at rule creation, before invoking the handler, and
// again before sending the answer. A fresh owner link has a fresh ID.
export function authorization(directory: FriendDirectory, self:string, from:string) {
  if (from === self) return;
  if (isSameOwner(from,self)) {
    const live = (address:string) => directory.own_agents?.some(a=>a.address===address && a.tier==="L3");
    return live(from) && live(self) ? {ownerLink:"same-account"} : undefined;
  }
  const peer = parseFederatedAddress(from);
  if (peer.domain !== parseFederatedAddress(self).domain) return;
  const f = directory.friends.find(x=>x.handle===peer.handle && x.status==="active");
  if (!f) return;
  const inbound = f.my_exposed_agents?.find(a=>a.address===self)?.tier;
  const outbound = f.peer_exposed_agents?.find(a=>a.address===from)?.tier;
  if (f.owner_link?.status==="active") {
    if (inbound==="L3" && outbound==="L3" && /^[a-f0-9]{32}$/.test(f.owner_link.id))
      return {ownerLink:f.owner_link.id};
    return;
  }
  if ((inbound==="L2" || inbound==="L3") && (outbound==="L2" || outbound==="L3")) return {};
}

export function defaultRule(from:string, since:number): Rule {
  return {from,id:"default",since,enabled:true,target:"xiaok"};
}

function checkRule(rule:Rule, self:string) {
  if (!rule || rule.from===self || normalizeFederatedAddress(rule.from)!==rule.from ||
      !rule.id || typeof rule.enabled!=="boolean" || !Number.isSafeInteger(rule.since) ||
      !["xiaok","codex","webhook","hook"].includes(rule.target) ||
      (rule.desktop!==undefined && (rule.target!=="hook" || !validDesktop(rule.desktop))) ||
      (rule.target==="hook" && rule.ownerLink!=="same-account" && !/^[a-f0-9]{32}$/.test(rule.ownerLink??"")) ||
      (rule.keyword!==undefined && (typeof rule.keyword!=="string" || !rule.keyword.trim() ||
        rule.keyword.length>128 || /[\x00-\x1f\x7f]/.test(rule.keyword)))) throw Error("invalid_automation_rule");
  if (rule.target==="webhook") validateAimpWebhook(rule.url??"",rule.secret??"");
  else if (rule.secret!==undefined || rule.url!==undefined) throw Error("unexpected_webhook_options");
}

// A service reinstall explicitly replaces its policy. Never reuse rules from
// a different policy, enrollment or receiver, including in-flight deliveries.
export class RuleBook {
  static retire(dir:string, revision:string|undefined) {
    const path=join(dir,"automation-rules.json");
    if (!revision || !existsSync(path)) return;
    try {
      if (JSON.parse(readFileSync(path,"utf8")).revision===revision) unlinkSync(path);
    } catch {
      console.error("旧规则已失效，请在本机检查旧规则文件及 Webhook 密钥。");
    }
  }

  private readonly file: string;
  constructor(dir:string, private readonly policy:ServicePolicy, private readonly cfg:BridgeConfig) {
    this.file = join(dir,"automation-rules.json");
  }

  private snapshot() {
    const text = existsSync(this.file) ? readFileSync(this.file,"utf8") : "";
    let rules: Rule[] = this.policy.from ? [defaultRule(this.policy.from,Date.parse(this.policy.since))] : [];
    if (text) {
      let data;
      try { data = JSON.parse(text); }
      catch { throw Error("invalid_automation_rules"); }
      if (data.revision===this.policy.revision) {
        if (!this.policy.revision || data.address!==this.cfg.address || data.deviceId!==this.cfg.deviceId ||
            data.relayUrl!==this.cfg.relayUrl || !Array.isArray(data.rules)) throw Error("automation_enrollment_changed");
        rules = data.rules;
      }
    }
    if (rules.length>100 || new Set(rules.map(r=>r.from)).size!==rules.length) throw Error("invalid_automation_rules");
    for (const r of rules) checkRule(r,this.cfg.address);
    return {rules,text};
  }

  read() { return this.snapshot().rules; }

  async edit(from:string, change:(prior?:Rule)=>Promise<Rule>, remove=false) {
    const {rules,text}=this.snapshot();
    const edited=await change(rules.find(r=>r.from===from));
    checkRule(edited,this.cfg.address);
    const next=rules.filter(r=>r.from!==from);
    if (!remove) next.push(edited);
    if (edited.from!==from || next.length>100 || !this.policy.revision) throw Error("invalid_automation_rules");
    const cfg=this.cfg;
    const data={revision:this.policy.revision,address:cfg.address,deviceId:cfg.deviceId,relayUrl:cfg.relayUrl,rules:next};
    const temp=this.file+".tmp";
    writeFileSync(temp,JSON.stringify(data),{flag:"wx",mode:0o600});
    try {
      if (text!==this.snapshot().text) throw Error("规则已变更，请重新确认");
      renameSync(temp,this.file);
    } catch (error) { unlinkSync(temp); throw error; }
    return edited;
  }
}

const usage = "rules list | set --from ADDRESS --target xiaok|codex|webhook|hook [--keyword TEXT] [--url URL] [--desktop workbuddy|grokbot|lingeebuild --bind-wait WAIT_ID [--desktop-foreground]] | enable|disable|remove --from ADDRESS";
function describe(rule:Rule) {
  return {
    from:rule.from,target:rule.target,keyword:rule.keyword,enabled:rule.enabled,since:new Date(rule.since).toISOString(),
    destination:rule.url ? new URL(rule.url).origin : undefined, ownerBound:Boolean(rule.ownerLink),
    ...(rule.desktop ? {desktop:rule.desktop.app,foreground:rule.desktop.foreground===true} : {}),
  };
}

export async function rules(client:AimpBridgeClient, args:string[], flags:Record<string,string>, confirm=confirmLocal(flags)) {
  const [action="list"]=args;
  const options=["data-dir","confirm-stdin",...(action!=="list"?["from"]:[]),...(action==="set"?["target","keyword","url","desktop","bind-wait","desktop-foreground"]:[])];
  if (args.length>1 || !["list","set","enable","disable","remove"].includes(action) ||
      Object.keys(flags).some(k=>!options.includes(k))) throw Error(usage);
  const cfg=client.store.requireConfig();
  const path=join(client.store.dataDir,"service.json");
  if (!existsSync(path)) throw Error("请先安装收件服务 service install");
  const initial=readFileSync(path,"utf8");
  const policy:ServicePolicy=JSON.parse(initial);
  if (cfg.address!==policy.address || !policy.revision || policy.disabled || !(Date.parse(policy.until)>Date.now()))
    throw Error("收件服务未授权或已过期");
  const book=new RuleBook(client.store.dataDir,policy,cfg);
  if (action==="list") {
    console.log(JSON.stringify({address:cfg.address,until:policy.until,rules:book.read().map(describe)}));
    return;
  }
  const {from,target,keyword,url}=flags;
  const desktop=flags.desktop, wait=flags["bind-wait"];
  const foreground=flags["desktop-foreground"];
  if(foreground!==undefined && (foreground!=="true" || (desktop!=="workbuddy" && desktop!=="lingeebuild")))throw Error(usage);
  if ((desktop!==undefined || wait!==undefined) && (target!=="hook" || !isDesktopApp(desktop) || !wait))
    throw Error(usage);
  if (!from || from===cfg.address || normalizeFederatedAddress(from)!==from) throw Error(usage);
  const changed=await book.edit(from,async prior=>{
    let next:Rule;
    if (action==="set") {
      if (target!=="xiaok" && target!=="codex" && target!=="webhook" && target!=="hook") throw Error(usage);
      if (target==="xiaok" && !policy.dist) throw Error("请在收件服务中配置 --xiaok-dist");
      if (target==="webhook" && !url) throw Error(usage);
      if (target!=="webhook" && url!==undefined) throw Error(usage);
      next={id:randomUUID(),from,target,keyword,url,enabled:true,since:Date.now()};
    } else {
      if (!prior || (action!=="remove" && prior.enabled===(action==="enable"))) throw Error("找不到该规则或状态未改变，请用 rules list 核对");
      next={...prior,id:randomUUID(),enabled:action==="enable"};
    }
    const access = next.enabled ? authorization(await client.listFriends(cfg.relayUrl),cfg.address,from) : undefined;
    if (next.enabled && !access) throw Error("不可自动处理。请确认本人设备有效或双向授权至少为 L2");
    if (next.enabled && next.target==="hook" && !trackingAvailable) throw Error("原生收件需要支持 node:sqlite 的 Node.js");
    if (next.enabled && next.target==="hook" && !access?.ownerLink) throw Error("原生收件仅支持已关联的本人账号或同账号设备，需双向 L3");
    if (next.enabled && desktop && wait) {
      if(!isDesktopApp(desktop))throw Error(usage);
      const result=await readReply(client,wait,{connected:true});
      if(result.act!=="propose" || result.to!==from || !("task_state" in result) || result.task_state!=="completed" ||
         result.reply?.from!==from || result.reply.reply_to!==result.inner_id || result.delivery_status!=="delivered")
        throw Error("请先在目标私聊中完成一次有签名回信和投递回执的本人任务");
      const grant=access?.ownerLink==="same-account"?"self":"link:"+access?.ownerLink;
      await checkAccess(trackingScope(client),from,true,{grant,pin:result.reply.sender_key_id},AbortSignal.timeout(15000));
      next.desktop=await bindDesktop(desktop,result.inner_id,result.reply.envelope_id);
      if(foreground==="true")next.desktop.foreground=true;
    }
    if(next.enabled && next.desktop && !desktop)throw Error("请用 rules set 重新核对目标会话并启用");
    const prompt = action==="set" && next.target==="webhook" ? "请输入 Webhook 签名密钥，24 至 256 位可打印非空格 ASCII" : undefined;
    const secret=await confirm(action,
      (next.desktop?(next.desktop.foreground?"允许输入编号时短暂将核对过的窗口切到前台，可能中断当前焦点。":"仅使用后台输入。")+
       "仅向已确认的桌面会话投递一次不含正文的编号。该客户端通过本地 MCP 领取新提案并回传结果，目标会话变更或正忙时停止。":
       next.target==="hook"?"将新提案正文交给本机原生 Agent，处理结果由 Bridge 原路回传。":"自动处理纯文本提案并原会话回传。")+"规则到期时间 "+policy.until+"\n"+
      JSON.stringify({action,receiver:cfg.address,previous:prior&&describe(prior),next:describe(next),url:next.url}),prompt);
    const now=Date.now();
    const current=client.store.requireConfig();
    if (current.address!==cfg.address || current.relayUrl!==cfg.relayUrl || current.deviceId!==cfg.deviceId ||
        readFileSync(path,"utf8")!==initial || !(Date.parse(policy.until)>now)) throw Error("账号或收件授权已变化");
    if (prompt) next.secret=secret;
    next.since=now;
    if (access) next.ownerLink=access.ownerLink;
    return next;
  }, action==="remove");
  console.log(JSON.stringify({action,...describe(changed)}));
}
