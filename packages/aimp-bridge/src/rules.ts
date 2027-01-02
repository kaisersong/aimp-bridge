import {authorizedReceiver} from "./service-identity.ts";
import {readPrivateText,privateRecord} from "./private-record.ts";
import { randomUUID } from "node:crypto";
import { existsSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { bloodNumber, bloodReal, bloodText } from "@aimp-relay/protocol";
import type { AimpBridgeClient, FriendDirectory } from "./client.ts";
import { confirmLocal } from "./confirm-local.ts";
import { trackingAvailable } from "./reply-store.ts";
import { validateAimpWebhook } from "./dispatch.ts";
import type { ServicePolicy } from "./service.ts";
import type { BridgeConfig } from "./store.ts";
import { bindDesktop, isDesktopApp, type DesktopBinding } from "./desktop-host.ts";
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
  const directoryData=JSON.stringify({friends:directory.friends,own_agents:directory.own_agents});
  const authorization=bloodText("service_access",64,directoryData,self,from);
  if (authorization==="denied")return;
  if (authorization==="friend")return {};
  return {ownerLink:authorization};
}

export function defaultRule(from:string, since:number): Rule {
  return {from,id:"default",since,enabled:true,target:"xiaok"};
}

function checkRule(rule:Rule, self:string) {
  if (!rule)throw Error("invalid_automation_rule");
  const {id,from,since,enabled,target,keyword,ownerLink,desktop}=rule;
  const meta=JSON.stringify({id,from,since,enabled,target,keyword,ownerLink,desktop});
  const action=bloodNumber("service_rule",meta,self,Number(rule.secret!==undefined || rule.url!==undefined));
  if(action===3)throw Error("unexpected_webhook_options");
  if(action===2)validateAimpWebhook(rule.url??"",rule.secret??"");
  else if(action!==1)throw Error("invalid_automation_rule");
}

// A service reinstall explicitly replaces its policy. Never reuse rules from
// a different policy, enrollment or receiver, including in-flight deliveries.
export class RuleBook {
  static retire(dir:string, revision:string|undefined) {
    const path=join(dir,"automation-rules.json");
    if (!revision || !existsSync(path)) return;
    try {
      if (privateRecord<{revision?:string}>(readPrivateText(path,"invalid_service_policy")).revision===revision) unlinkSync(path);
    } catch {
      console.error("旧规则已失效，请在本机检查旧规则文件及 Webhook 密钥。");
    }
  }

  private readonly file: string;
  constructor(dir:string, private readonly policy:ServicePolicy, private readonly cfg:BridgeConfig) {
    this.file = join(dir,"automation-rules.json");
  }

  private members(rules:Rule[],edited?:Rule,from?:string) {
    const senders=JSON.stringify({senders:rules.map(r=>r?.from)});
    if (bloodNumber("rule_members",senders,Number(!!edited),Number(edited?.from===from),
      Number(!!this.policy.revision))!==1) throw Error("invalid_automation_rules");
  }

  private snapshot() {
    const text = existsSync(this.file) ? readPrivateText(this.file,"invalid_automation_rule") : undefined;
    const data=text===undefined ? undefined :
      privateRecord<{revision?:string;address:string;deviceId:string;relayUrl:string;rules:Rule[]}>(
        text,"invalid_automation_rules");
    const source=bloodNumber("rule_source",Number(text!==undefined),
      Number(typeof data?.revision==="string" && !!data.revision),Number(data?.revision===this.policy.revision),
      Number(data?.address===this.cfg.address),Number(data?.deviceId===this.cfg.deviceId),
      Number(data?.relayUrl===this.cfg.relayUrl),Number(Array.isArray(data?.rules)),
      Number([data?.address,data?.deviceId,data?.relayUrl].every(value=>typeof value==="string" && !!value)));
    if(source===3)throw Error("automation_enrollment_changed");
    if(source!==1 && source!==2)throw Error("invalid_automation_rules");
    const rules=source===2 ? data!.rules :
      this.policy.from ? [defaultRule(this.policy.from,Date.parse(this.policy.since))] : [];
    this.members(rules);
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
    this.members(next,edited,from);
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
  const cfg=client.store.requireConfig();
  const marks=Object.fromEntries(Object.entries(flags).map(([key,value])=>[key,
    ["target","desktop","desktop-foreground"].includes(key)?value:!!value]));
  const command=bloodNumber("rule_args",JSON.stringify({action,from:flags.from,flags:marks}),cfg.address,args.length);
  if(command===0)throw Error(usage);
  const path=join(client.store.dataDir,"service.json");
  if (!existsSync(path)) throw Error("请先安装收件服务 service install");
  const initial=readPrivateText(path,"invalid_service_policy");
  const policy:ServicePolicy=privateRecord(initial,"invalid_service_policy");
  const current=(now:number,enabled=false,live=false,same=true)=>{
    const enrolled=client.store.requireConfig();
    return bloodNumber("rule_current",Number(enrolled.address===cfg.address && authorizedReceiver(client,policy,enrolled)),
      Number(enrolled.deviceId===cfg.deviceId),Number(enrolled.relayUrl===cfg.relayUrl),
      Number(!!policy?.revision && readPrivateText(path,"invalid_service_policy")===initial),Number(!policy?.disabled),
      Number(enabled),Number(live),Number(same),bloodReal(now),bloodReal(Date.parse(policy?.until??"")))===1;
  };
  if(!current(Date.now()))throw Error("收件服务未授权或已过期");
  const book=new RuleBook(client.store.dataDir,policy,cfg);
  if (command===1) {
    console.log(JSON.stringify({address:cfg.address,until:policy.until,rules:book.read().map(describe)}));
    return;
  }
  const {target,keyword,url}=flags;
  const from=flags.from!;
  const desktop=flags.desktop, wait=flags["bind-wait"];
  const foreground=flags["desktop-foreground"];
  const changed=await book.edit(from,async prior=>{
    const change=bloodNumber("rule_change",command,prior?(prior.enabled?2:1):0,target??"",Number(!!policy.dist));
    if(change===0)throw Error("找不到该规则或状态未改变，请用 rules list 核对");
    if(change===6)throw Error("请在收件服务中配置 --xiaok-dist");
    const next:Rule=change===2 ?
      {id:randomUUID(),from,target:target as Rule["target"],keyword,url,enabled:true,since:Date.now()} :
      {...prior!,id:randomUUID(),enabled:change===3};
    const lookup=async()=>next.enabled ? authorization(await client.listFriends(cfg.relayUrl),cfg.address,from) : undefined;
    const access=await lookup();
    const admit=bloodNumber("rule_admit",Number(next.enabled),access?.ownerLink?2:access?1:0,
      Number(next.target==="hook"),Number(trackingAvailable),Number(!!next.desktop),Number(!!desktop));
    if(admit!==1 && admit!==6)throw Error([
      "不可自动处理。请确认本人设备有效或双向授权至少为 L2",
      "原生收件需要支持 node:sqlite 的 Node.js",
      "原生收件仅支持已关联的本人账号或同账号设备，需双向 L3",
      "请用 rules set 重新核对目标会话并启用",
    ][admit-2]??"invalid_automation_rule");
    if(admit===6) {
      if(!isDesktopApp(desktop))throw Error(usage);
      const result=await readReply(client,wait!,{connected:true});
      if(!result.reply || bloodNumber("rule_proof",result.act,Number(result.to===from),
        "task_state" in result?result.task_state??"":"",Number(result.reply.from===from),
        Number(result.reply.reply_to===result.inner_id),result.delivery_status??"")!==1)
        throw Error("请先在目标私聊中完成一次有签名回信和投递回执的本人任务");
      const grant=access?.ownerLink==="same-account"?"self":"link:"+access?.ownerLink;
      await checkAccess(trackingScope(client),from,true,{grant,pin:result.reply.sender_key_id},AbortSignal.timeout(15000));
      next.desktop=await bindDesktop(desktop,result.inner_id,result.reply.envelope_id);
      if(foreground==="true")next.desktop.foreground=true;
    }
    const prompt = change===2 && next.target==="webhook" ? "请输入 Webhook 签名密钥，24 至 256 位可打印非空格 ASCII" : undefined;
    const secret=await confirm(action,
      (next.desktop?(next.desktop.foreground?"允许输入编号时短暂将核对过的窗口切到前台，可能中断当前焦点。":"仅使用后台输入。")+
       "仅向已确认的桌面会话投递一次不含正文的编号。该客户端通过本地 MCP 领取新提案并回传结果，目标会话变更或正忙时停止。":
       next.target==="hook"?"将新提案正文交给本机原生 Agent，处理结果由 Bridge 原路回传。":"自动处理纯文本提案并原会话回传。")+"规则到期时间 "+policy.until+"\n"+
      JSON.stringify({action,receiver:cfg.address,previous:prior&&describe(prior),next:describe(next),url:next.url}),prompt);
    if(!current(Date.now()))throw Error("账号或收件授权已变化");
    const fresh=await lookup();
    const now=Date.now();
    if(!current(now,next.enabled,!!fresh,fresh?.ownerLink===access?.ownerLink))throw Error("账号或收件授权已变化");
    if (prompt) next.secret=secret;
    next.since=now;
    if (access) next.ownerLink=access.ownerLink;
    return next;
  }, command===5);
  console.log(JSON.stringify({action,...describe(changed)}));
}
