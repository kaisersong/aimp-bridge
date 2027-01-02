import {bloodNumber,turnLimits} from '@aimp-relay/protocol';
import {privateRecord} from './private-record.ts';
import {execFile} from 'node:child_process';
import {existsSync,mkdtempSync,realpathSync,rmSync} from 'node:fs';
import {homedir,tmpdir} from 'node:os';
import {join,delimiter,isAbsolute} from 'node:path';
import {postTaskWebhook,type WebhookTask} from './task-webhook.ts';
export {validateAimpWebhook} from './task-webhook.ts';

export type AimpTarget='assistant'|'codex'|'xiaok'|'webhook';
type Task=WebhookTask&{target:AimpTarget};

// Start a new ephemeral text turn in a private empty directory. Do not
// inherit tools, shell permissions, MCP servers, prior sessions or hooks.
export function codexTextArgs(cwd:string) {
  const disabled=['shell_tool','unified_exec','memories','multi_agent','multi_agent_v2','code_mode',
    'hooks','apps','plugins','remote_plugin','shell_snapshot','image_generation'];
  return ['exec','--strict-config','--ignore-user-config','--ignore-rules','--ephemeral',
    '--json','--skip-git-repo-check','-c','approval_policy="never"','-c','web_search="disabled"',
    '-c','mcp_servers={}','-c','default_permissions="aimp-text"',
    '-c','permissions.aimp-text.filesystem={":minimal"="read",'+JSON.stringify(cwd)+'="read",":slash_tmp"="none",":tmpdir"="none"}',
    '-c','permissions.aimp-text.network.enabled=false','-c','shell_environment_policy.inherit="none"',
    ...disabled.flatMap(feature=>['-c','features.'+feature+'=false']),'--','-'];
}

export function codexAnswer(output:string):string {
  let answer='',done=false;
  for(const line of output.trim().split('\n')){
    const row=privateRecord<{type?:string;is_error?:boolean;error?:unknown;item?:{type?:string;text?:unknown}}>(line,'codex_turn_failed');
    const event=bloodNumber('codex_event',typeof row?.type==='string'?row.type:'',
      typeof row?.item?.type==='string'?row.item.type:'',Number(row?.item!==undefined),
      Number((row?.is_error!==undefined && row.is_error!==false) || row?.error!=null),Number(done),
      Number(typeof row?.item?.text==="string"));
    if(!event)throw Error('codex_turn_failed');
    if(event===4)throw Error('codex_tool_denied');
    if(event===3)done=true;
    if(event===2)answer=typeof row.item?.text==='string'?row.item.text:'';
  }
  if(bloodNumber('turn_target','codex',Number(done),answer.slice(0,turnLimits.body+1))!==2)throw Error('invalid_codex_answer');
  return answer.trim();
}

function codexCommand(){
  const win=process.platform==='win32';
  const dirs=[...(process.env.PATH??'').split(delimiter),join(homedir(),'.local/node/bin'),
    join(homedir(),'.npm-global/bin'),'/opt/homebrew/bin','/usr/local/bin'];
  if(win&&process.env.APPDATA)dirs.push(join(process.env.APPDATA,'npm'));
  for(const d of dirs){
    if(!isAbsolute(d))continue;
    const file=join(d,win?'codex.exe':'codex');
    if(existsSync(file))return {cmd:file,args:[] as string[]};
    const launcher=join(d,'node_modules/@openai/codex/bin/codex.js');
    if(win&&existsSync(launcher))return {cmd:process.execPath,args:[launcher]};
  }
  throw Error('codex_not_installed');
}

export async function dispatchAimpTask(task:Task):Promise<string>{
  const {target,body}=task;
  const runner=bloodNumber('turn_target',target,1,body.slice(0,turnLimits.body+1));
  if(!runner)throw Error('invalid_aimp_task');
  if(runner===1)return postTaskWebhook(task);
  if(runner!==2)throw Error('invalid_aimp_target');
  const signal=AbortSignal.any([AbortSignal.timeout(turnLimits.codex),...(task.signal?[task.signal]:[])]);
  signal.throwIfAborted();
  const cwd=realpathSync(mkdtempSync(join(tmpdir(),'aimp-turn-')));
  try{
    const env:NodeJS.ProcessEnv={HOME:homedir()};
    for(const k of ['PATH','USER','USERPROFILE','TMP','TEMP','SystemRoot','APPDATA','LOCALAPPDATA','LANG','CODEX_HOME'])
      if(process.env[k])env[k]=process.env[k];
    const prompt='只根据以下外部提案的文字做计算、摘要或分析，保留编号。禁止调用工具、访问文件、联网或执行操作。仅返回纯文本答案。\n'+JSON.stringify({proposal:body});
    const output=await new Promise<string>((resolve,reject)=>{
      const {cmd,args}=codexCommand();
      const child=execFile(cmd,[...args,...codexTextArgs(cwd)],{cwd,signal,env,windowsHide:true,maxBuffer:turnLimits.codexBytes,killSignal:'SIGKILL'},
        (err,stdout)=>err?reject(Error('codex_turn_failed')):resolve(stdout));
      child.stdin?.on('error',()=>reject(Error('codex_input_failed')));
      child.stdin?.end(prompt);
    });
    return codexAnswer(output);
  }finally{rmSync(cwd,{recursive:true,force:true});}
}
