/** Headed real-browser IPC acceptance against a disposable fixture, not live SOC/ELK acceptance. */
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { spawn } from 'node:child_process';
import { createInterface } from 'node:readline';
import { once } from 'node:events';
import { mkdtemp,writeFile,rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';
const accounts={A:{username:'fixture_a',password:'fixture-password-a'},B:{username:'fixture_b',password:'fixture-password-b'}};
const scenario=process.env.SOC_BROWSER_FIXTURE_SCENARIO??'SESSION_REVOKE';
assert.ok(['SESSION_REVOKE','AUTO_SESSION_REVOKE','AUTO_IP_BLOCK'].includes(scenario));
const decoyId = process.env.SOC_BROWSER_FIXTURE_DECOY ?? 'ADMIN_BACKUP';
const decoyPath = {ADMIN_BACKUP:'/api/demo/decoy-admin-backup',SERVER_CONFIG:'/api/demo/decoy-server-config',INTERNAL_EXPORT:'/api/demo/decoy-internal-export'}[decoyId];
const sessions=new Map(),seen=[],network=[];let source,phase='init',rateRequests=0,blocked=false;
const html=`<!doctype html><title>SOC browser fixture</title><button id="account-icon">Login</button><div id="login-overlay" hidden><form id="login-form"><input id="username"><input id="password" type="password"><button>Login</button></form></div><script>
document.querySelector('#account-icon').onclick=()=>document.querySelector('#login-overlay').hidden=false;
document.querySelector('#login-form').onsubmit=async event=>{event.preventDefault();let response=await fetch('/api/auth/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:document.querySelector('#username').value,password:document.querySelector('#password').value})});await response.json();if(response.ok)document.querySelector('#login-overlay').hidden=true;};</script>`;
const server=createServer(async(req,res)=>{
  network.push([req.method,req.url]);
  res.setHeader('Cache-Control','no-store');res.setHeader('X-Request-ID','fixture-request-123');
  if (req.url === '/api/auth/csrf') {
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify({ token: 'fixture-csrf' }));
    return;
  }
  if(req.url==='/'){res.setHeader('Content-Type','text/html');res.end(html);return;}
  if(req.url==='/api/auth/login'&&req.method==='POST'){
    assert.equal(req.headers['x-xsrf-token'], 'fixture-csrf');
    let bytes='';for await(const chunk of req){bytes+=chunk;if(bytes.length>4096){res.writeHead(413);res.end();return;}}
    const value=JSON.parse(bytes);const account=Object.values(accounts).find(a=>a.username===value.username&&a.password===value.password);
    if(!account){res.writeHead(401);res.end();return;}
    const id=randomUUID();sessions.set(id,{user:account.username,revoked:false});
    res.setHeader('Set-Cookie',`fixture_session=${id};HttpOnly;SameSite=Strict;Path=/`);res.end('{}');return;
  }
  const id=req.headers.cookie?.match(/fixture_session=([^;]+)/)?.[1];const session=sessions.get(id);
  if(req.url===decoyPath){source=id;seen.push({kind:'DECOY',id});res.writeHead(404);res.end('Not found');return;}
  if (req.url === '/api/demo/validation-probe' && scenario === 'AUTO_IP_BLOCK' && phase === 'DECOY:A1') {
    source = id; rateRequests++; res.writeHead(200); res.end('OK'); if (rateRequests === 60) blocked = true; return;
  }
  if(req.url==='/api/demo/validation-probe'){seen.push({kind:'PROBE',id});res.writeHead(blocked?403:session&&!session.revoked?200:401);res.end('OK');return;}
  res.writeHead(404);res.end();
});
await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
const directory=await mkdtemp(join(tmpdir(),'soc-headed-fixture-'));
let child,exit;
try {
  const file=join(directory,'accounts.json');await writeFile(file,JSON.stringify({origin:`http://127.0.0.1:${server.address().port}`,...accounts}),{mode:0o600});
  child=spawn(process.execPath,['--max-old-space-size=256',process.env.SOC_BROWSER_FIXTURE_RUNNER??new URL('./runner.mjs',import.meta.url).pathname],{stdio:['pipe','pipe','pipe']});
  exit=once(child,'exit');child.stderr.resume();let output='';const queue=[];let waiter;
  createInterface({input:child.stdout}).on('line',line=>{output+=line;if(output.length>65536)child.kill();const value=JSON.parse(line);if(waiter){const deliver=waiter;waiter=null;deliver(value);}else queue.push(value);});
  const next=()=>Promise.race([queue.length?Promise.resolve(queue.shift()):new Promise(resolve=>{waiter=resolve;}),new Promise((_,reject)=>{setTimeout(()=>reject(Error('Browser IPC fixture timed out at '+phase+' '+JSON.stringify(network))),90000).unref();})]);
  const send=value=>child.stdin.write(JSON.stringify(value)+'\n');
  send({type:'init',credential_file:file,scenario,...(scenario === 'AUTO_IP_BLOCK' ? {} : {decoy_id:decoyId})});
  assert.deepEqual(await next(),{type:'ready',contexts:['A1','A2','B1']});
  async function request(kind,context,status){phase=kind+':'+context;send({type:'request',kind,context,nonce:'a'.repeat(64)});const value=await next();assert.equal(value.type,'observed');assert.equal(value.kind,kind);assert.equal(value.context,context);assert.equal(value.status,status);}
  for(const label of ['A1','A2','B1'])await request('BASELINE',label,200);
  if(scenario==='AUTO_IP_BLOCK'){
    await request('DECOY','A1',200);assert.equal(rateRequests,60);assert.ok(source);
    for(const label of ['A1','A2','B1'])await request('AFTER_RESPONSE',label,403);
    blocked=false;await request('AFTER_RESPONSE','A1',200);
    assert.equal(seen[3].id,source);assert.equal(seen[6].id,source);
  }else {
    await request('DECOY','A1',404);assert.ok(source);sessions.get(source).revoked=true;
    await request('AFTER_RESPONSE','A1',401);await request('AFTER_RESPONSE','A2',200);await request('AFTER_RESPONSE','B1',200);
    assert.equal(seen[0].id,source);assert.equal(seen[4].id,source);
  }
  assert.equal(sessions.size,3);assert.notEqual(seen[0].id,seen[1].id);assert.equal(sessions.get(seen[0].id).user,sessions.get(seen[1].id).user);
  assert.notEqual(sessions.get(seen[0].id).user,sessions.get(seen[2].id).user);
  for(const secret of [accounts.A.password,accounts.B.password,'a'.repeat(64),...sessions.keys()])assert.ok(!output.includes(secret));
  phase='stop';send({type:'stop'});assert.equal((await next()).type,'stopped');await exit;
  process.stdout.write(JSON.stringify({passed:true,headed:true,scenario,contexts:3,original_cookie_retained:true,stdout_redacted:true,live_soc_or_elk:false})+'\n');
} finally {
  if(child&&child.exitCode===null){child.kill('SIGTERM');await Promise.race([exit,new Promise(resolve=>setTimeout(resolve,5000))]);if(child.exitCode===null)child.kill('SIGKILL');}
  server.closeAllConnections();await new Promise(resolve=>server.close(resolve));await rm(directory,{recursive:true,force:true});
}
