import {bloodNumber,turnLimits} from '@aimp-relay/protocol';
import {privateRecord} from './private-record.ts';
import {createHash,createHmac} from 'node:crypto';
import {lookup} from 'node:dns/promises';
import {request as https} from 'node:https';
import {request as http} from 'node:http';
import {isIP} from 'node:net';
import {setTimeout as delay} from 'node:timers/promises';

export interface WebhookTask {
  id:string;thread:string;from:string;to:string;body:string;
  url?:string;secret?:string;signal?:AbortSignal;
}

function endpoint(url:string,secret:string){
  const invalid=()=>Error('invalid_aimp_webhook');
  if(typeof url!=='string'||typeof secret!=='string')throw invalid();
  let u:URL;
  try{ u=new URL(url); }catch{throw invalid();}
  const authority=url.split('/')[2]??'';
  const scheme=url.startsWith('http://')&&u.port&&authority==='127.0.0.1:'+u.port?1:url.startsWith('https://')?2:0;
  const clean=!/[\s\\?#]/.test(url)&&!/[^!-~]/.test(secret);
  const origin=bloodNumber('webhook_origin',u.hostname,scheme,Number(clean),isIP(u.hostname),
    Number(!!(u.username||u.password||authority.includes('@'))),url.length,secret.length);
  if(!origin)throw invalid();
  return {url:u,local:origin===1};
}

export function validateAimpWebhook(url:string,secret:string):void {
  endpoint(url,secret);
}

// Resolve once and connect to exactly that address. Proxies and redirects
// must not cause a second resolver lookup.
export function publicWebhookAddress(ip:string):boolean {
  return isIP(ip)===4 && bloodNumber('webhook_address',ip)===1;
}

export async function postTaskWebhook(task:WebhookTask):Promise<string> {
  const {id,thread,from,to,body,url='',secret=''}=task;
  const {url:u,local}=endpoint(url,secret);
  const signal=AbortSignal.any([AbortSignal.timeout(turnLimits.webhook),...(task.signal?[task.signal]:[])]);
  signal.throwIfAborted();
  const ip=local?'127.0.0.1':(await lookup(u.hostname,{family:4})).address;
  if (!local&&!publicWebhookAddress(ip)) throw Error('blocked_webhook_address');
  const eventId=createHash('sha256').update(JSON.stringify([from,to,id])).digest('hex');
  const payload=Buffer.from(JSON.stringify({version:1,event:'task.proposed',event_id:eventId,id,thread,from,to,body}));
  async function attempt(index:number):Promise<string|null> {
    signal.throwIfAborted();
    const at=String(Math.floor(Date.now()/1000));
    const signature=createHmac('sha256',secret).update(at+'.').update(payload).digest('hex');
    return new Promise((resolve,reject)=>{
      const fail=()=>reject(Error('webhook_failed'));
      const req=(local?http:https)({
        hostname:ip,port:u.port||443,path:u.pathname,method:'POST',agent:false,signal,
        ...(local?{}:{servername:u.hostname,rejectUnauthorized:true}),
        headers:{host:u.host,'content-type':'application/json','content-length':payload.length,
          'idempotency-key':eventId,'x-aimp-timestamp':at,'x-aimp-signature':'v1='+signature},
      },res=>{
        res.once('error',fail);
        // Only retry explicit throttling before acceptance. A lost response,
        // 5xx or ambiguous acknowledgement must never replay an external action.
        const mime=(res.headers['content-type']??'').split(';',1)[0]??'';
        const decision=bloodNumber('webhook_response',res.statusCode??0,mime,index);
        if(decision!==1){
          res.destroy();
          if(decision===2)resolve(null);
          else if(decision===3)reject(Error('webhook_rate_limited'));
          else fail();
          return;
        }
        let size=0;
        const chunks:Buffer[]=[];
        res.on('data',(b:Buffer)=>{
          size+=b.length;
          if(size>turnLimits.webhookBytes){res.destroy();fail();}else chunks.push(b);
        });
        res.once('end',()=>{
          try{
            const raw=new TextDecoder('utf-8',{fatal:true}).decode(Buffer.concat(chunks));
            const result=privateRecord<{answer?:unknown;event_id?:unknown}>(raw);
            const answer=result?.answer;
            if(typeof answer!=='string')return fail();
            const exposed=answer.includes(secret)||answer.includes(signature);
            const belongs=result.event_id===undefined||result.event_id===eventId;
            if(!bloodNumber('webhook_answer',exposed?'':answer,Number(belongs),Number(exposed)))return fail();
            resolve(answer.trim());
          }catch{fail();}
        });
      });
      req.once('error',fail);
      req.end(payload);
    });
  }
  const first=await attempt(0);
  if(first!==null)return first;
  await delay(turnLimits.retry,undefined,{signal});
  const retry=await attempt(1);
  if(retry===null)throw Error('webhook_rate_limited');
  return retry;
}
