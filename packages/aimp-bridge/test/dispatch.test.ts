import {test} from 'vitest';
import assert from 'node:assert/strict';
import {createHmac,randomBytes} from 'node:crypto';
import {createServer,type RequestListener} from 'node:http';
import {once} from 'node:events';
import {postTaskWebhook,publicWebhookAddress,validateAimpWebhook} from '../src/task-webhook.ts';
import {codexAnswer,codexTextArgs} from '../src/dispatch.ts';

const secret=randomBytes(28).toString('hex');
const proposal={id:'p1',thread:'t1',from:'a@one.example',to:'b@two.example',body:'count 2+2',secret};
async function server(handler:RequestListener,run:(url:string)=>Promise<void>){
  const srv=createServer(handler);
  try{
    srv.listen(0,'127.0.0.1');
    await once(srv,'listening');
    const address=srv.address();
    assert.ok(address&&typeof address==='object');
    await run('http://127.0.0.1:'+address.port+'/tasks');
  }finally{srv.closeAllConnections();srv.close();}
}

test('signed task retries explicit throttling with the same event identifier',async()=>{
  const events:string[]=[];
  await server((req,res)=>{
    const chunks:Buffer[]=[];
    req.on('data',b=>chunks.push(b));
    req.on('end',()=>{
      const raw=Buffer.concat(chunks);
      const payload=JSON.parse(raw.toString());
      const sig=createHmac('sha256',secret).update(req.headers['x-aimp-timestamp']+'.').update(raw).digest('hex');
      events.push(payload.event_id);
      if(req.method!=='POST'||req.url!=='/tasks'||req.headers['x-aimp-signature']!=='v1='+sig||
        req.headers['idempotency-key']!==payload.event_id||payload.event!=='task.proposed'||
        payload.body!==proposal.body||payload.thread!==proposal.thread||raw.includes(secret)){
        res.writeHead(400).end();return;
      }
      if(events.length===1){res.writeHead(429).end();return;}
      res.writeHead(200,{'content-type':'application/json'}).end(JSON.stringify({answer:'4',event_id:payload.event_id}));
    });
  },async url=>{assert.equal(await postTaskWebhook({...proposal,url}),'4');});
  assert.equal(events.length,2);
  assert.ok(events[0]&&events[0]===events[1]);
});

test('never follows redirects, repeats an ambiguous request or forwards malformed answers',async()=>{
  let calls=0;
  await server((req,res)=>{
    const n=++calls;
    if(n===1){res.writeHead(307,{location:'/redirected'}).end();return;}
    if(n===2){req.socket.destroy();return;}
    if(n===3){res.writeHead(503).end();return;}
    if(n===4){res.writeHead(200,{'content-type':'text/plain'}).end('{"answer":"no"}');return;}
    const body=[{answer:secret},{answer:'x',event_id:'mismatched'},{answer:'x'.repeat(26000)},{answer:42}][n-5];
    res.writeHead(200,{'content-type':'application/json'}).end(JSON.stringify(body));
  },async url=>{
    for(let i=1;i<=8;i++){
      await assert.rejects(postTaskWebhook({...proposal,url}));
      assert.equal(calls,i);
    }
  });
});

test('requires a configured public HTTPS host or an explicit local-only port',()=>{
  for(const url of ['http://example.org','http://127.0.0.1','http://127.1:9900','https://example.org/#secret',
    'https://user:pass@example.org/','https://example.org?key=a','https://192.168.1.1','https://[::1]/','https://intranet.local']){
    assert.throws(()=>validateAimpWebhook(url,secret));
  }
  for(const ip of ['::1','10.20.30.40','127.0.0.2','100.64.2.1','169.254.169.254','172.19.1.2','198.18.42.1','192.168.5.6','224.0.0.1'])
    assert.equal(publicWebhookAddress(ip),false);
  assert.equal(publicWebhookAddress('8.8.8.8'),true);
  assert.throws(()=>validateAimpWebhook('https://example.org/','short'));
  validateAimpWebhook('https://example.org/tasks',secret);
});

test('isolated CLI turns accept final text only',()=>{
  const args=codexTextArgs('/empty');
  assert.ok(args.includes('--ignore-user-config')&&args.includes('--ephemeral')&&args.includes('features.shell_tool=false'));
  const message='{"type":"item.completed","item":{"type":"agent_message","text":"4"}}';
  const end='{"type":"turn.completed"}';
  assert.equal(codexAnswer(message+'\n'+end),'4');
  assert.throws(()=>codexAnswer(message));
  assert.throws(()=>codexAnswer('{"type":"item.started","item":{"type":"command_execution"}}\n'+message+'\n'+end));
});

test('validates each JSONL event before trusting a text-only completion',()=>{
  const message='{"type":"item.completed","item":{"type":"agent_message","text":"ok"}}';
  const end='{"type":"turn.completed"}';
  for(const row of [
    '{"type":"error","type":"turn.started"}',
    '{"type":"item.started","item":{"type":"command_execution","t\\u0079pe":"reasoning"}}',
    '{"type":"turn.started","is_error":true,"is_error":false}',
  ])assert.throws(()=>codexAnswer(row+'\n'+message+'\n'+end));
});

test('rejects ambiguous or undecodable webhook responses with one attempt per event',async()=>{
  let count=0;
  const variants=[
    Buffer.from('{"answer":"discarded","a\\u006Eswer":"ok"}'),
    Buffer.concat([Buffer.from('{"answer":"invalid'),Buffer.from([255]),Buffer.from('"}')]),
    Buffer.from('{"answer":"ok","event_id":"a","event_id":null}'),
    Buffer.from('{"answer":"ok\\u0000"}'),
  ];
  await server((_req,res)=>{
    res.writeHead(200,{'Content-Type':'application/json'}).end(variants[count++]);
  },async url=>{
    for(const _ of variants)await assert.rejects(postTaskWebhook({...proposal,url}),'invalid response');
    assert.equal(count,variants.length);
  });
});

test('keeps local, shared and reserved IPv4 ranges separate from public webhook addresses',()=>{
  for(const [a,b,allowed] of [
    ['100.63.255.255','100.128.0.0',true],['100.64.0.0','100.127.255.255',false],
    ['172.15.255.255','172.32.0.0',true],['172.16.0.0','172.31.255.255',false],
    ['198.18.0.0','198.19.255.255',false],['192.0.2.15','198.51.100.3',false],
    ['203.0.113.12','192.88.99.4',false],['0.1.2.3','255.255.255.255',false],
  ] as const)for(const ip of [a,b])assert.equal(publicWebhookAddress(ip),allowed,ip);
  for(const name of ['example.local.','test.internal','example.localhost','invalid..org','name-.com'])
    assert.throws(()=>validateAimpWebhook('https://'+name,secret));
  validateAimpWebhook('https://example.org./tasks',secret);
});

test('a text completion cannot repair malformed events, controls or a failed turn',()=>{
  const end='{"type":"turn.completed"}';
  const row=(text:unknown)=>JSON.stringify({type:"item.completed",item:{type:"agent_message",text}});
  const answer=row('final');
  for(const prefix of [
    '{}','null','{"type":"item.completed"}','{"type":"item.started","item":false}',
    '{"type":"turn.started","is_error":"false"}','{"type":"turn.started","error":"failed"}',
    '{"type":"turn.completed","item":{"type":"agent_message"}}',row(false),
  ])assert.throws(()=>codexAnswer([prefix,answer,end].join('\n')));
  for(const text of ['a\0b','ok\u001b[1m','\u007f','x'.repeat(4001)])
    assert.throws(()=>codexAnswer([row(text),end].join('\n')));
  assert.equal(codexAnswer([row('你好\r\nok\t🧪'),end].join('\n')),'你好\r\nok\t🧪');
});
