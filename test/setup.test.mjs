import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, readFile, realpath, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { createInterface } from 'node:readline';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { parseEnv } from 'node:util';
import { openQrCredentialStore } from '../offline/ilink/credential-store.js';
import { authorize, certificate, key, loopback, origin, redirect } from './fixtures/standalone-https.mjs';

const cwd = fileURLToPath(new URL('../',import.meta.url));

async function sandbox(t) {
  const parent = await realpath(tmpdir());
  const home = await mkdtemp(join(parent,'dotbridge clean '));
  t.after(async () => {
    assert.equal(dirname(await realpath(home)),parent);
    await rm(home,{recursive:true,maxRetries:4,retryDelay:250});
  });
  const { SystemRoot, SystemDrive, WINDIR, PATH } = process.env;
  const env = {SystemRoot,SystemDrive,WINDIR,PATH,HOME:home,USERPROFILE:home,LOCALAPPDATA:home};
  const config = join(home,'.config','dotbridge');
  const creds = join(config,'credentials');
  function run(...args) {
    const result=spawnSync(process.execPath,['scripts/setup.mjs',...args],{
      env,cwd,encoding:'utf8',windowsHide:true,timeout:25000
    });
    assert.equal(result.signal,null);
    return result;
  }
  return {home,env,config,creds,run};
}

test('init validates the public and callback origins before creating private state and never replaces keys',async t=>{
  const {run,config,creds}=await sandbox(t);
  for (const invalid of ['http://bridge.test','https://127.0.0.1','https://bridge.test:8443','https://bridge.test/'])
    assert.equal(run('init','--origin',invalid,'--redirect',redirect).status,1);
  assert.equal(run('init','--origin',origin,'--redirect',redirect,'--callback','https://elsewhere.test').status,1);
  const first=run('init','--origin',origin,'--redirect',redirect);
  assert.equal(first.status,0,first.stderr);
  const secrets=await Promise.all(['owner-key','adapter-key','relay-token','peer-ops-key','proactive-dispatch-key']
    .map(async name=>(await readFile(join(creds,name),'utf8')).trim()));
  assert.equal(new Set(secrets).size,5);
  for(const value of secrets){
    assert.ok(/^[A-Za-z0-9_-]{43}$/u.test(value));
    assert.ok(!(first.stdout+first.stderr).includes(value));
  }
  assert.equal(run('init','--origin',origin,'--redirect',redirect).status,1);
  assert.ok((await readFile(join(creds,'owner-key'),'utf8')).trim()===secrets[0]);
  assert.equal(run('check').status,1);
  const api=parseEnv(await readFile(join(config,'api.env'),'utf8'));
  assert.equal(api.DOTBRIDGE_ALLOW_BUSINESS,'0');
  assert.equal(api.DOTBRIDGE_ALLOW_PROACTIVE,'0');
});

test('fresh private installation starts the real HTTPS API closed, discovers OAuth and lists MCP tools',
  {timeout:90000},async t=>{
  const {home,env,config,creds,run}=await sandbox(t);
  const init=run('init','--origin',origin,'--redirect',redirect);
  assert.equal(init.status,0,init.stderr);
  const store=await openQrCredentialStore(join(home,'.local','state','dotbridge','ilink'));
  assert.equal(await store.load(),null);
  assert.equal(await store.create({pairingId:randomUUID(),botId:'test-bot',scannerId:'test-owner',botToken:key()}),true);
  const bindings=run('bindings');
  assert.equal(bindings.status,0,bindings.stderr);
  const ids=JSON.parse(await readFile(join(config,'bindings.json'),'utf8'));
  assert.ok(Object.keys(ids).length===2 && ids.bindingKey===ids.proactiveBindingFingerprint);
  assert.ok(Object.values(ids).every(x=>/^[0-9a-f]{64}$/u.test(x)&&!bindings.stdout.includes(x)));
  assert.equal(run('bindings').status,1);
  assert.equal(run('check').status,1);
  const tls=await certificate(home);
  await writeFile(join(creds,'tls-chain'),tls.cert,{mode:0o600});
  await writeFile(join(creds,'tls-key'),tls.key,{mode:0o600});
  const check=run('check');
  assert.equal(check.status,0,check.stderr);
  const probe=createServer();
  probe.listen(0,'127.0.0.1');
  await once(probe,'listening');
  const port=probe.address().port;
  await new Promise(resolve=>probe.close(resolve));
  const api=spawn(process.execPath,['--env-file='+join(config,'api.env'),'runtime/main.mjs'],{
    cwd,env:{...env,DOTBRIDGE_HTTPS_PORT:String(port)},windowsHide:true,stdio:['ignore','pipe','pipe']
  });
  try {
    const lines=createInterface({input:api.stdout});
    const first=await Promise.race([once(lines,'line',{signal:t.signal}),once(api,'exit').then(()=>['exit'])]);
    assert.equal(first[0],'dotbridge https_closed_ready');
    const fetcher=loopback(port,tls.cert);
    for(const endpoint of ['/.well-known/oauth-authorization-server','/.well-known/oauth-protected-resource/mcp']){
      const result=await fetcher(endpoint);
      assert.equal(result.status,200);
      assert.ok(await result.json());
    }
    const secret=async name=>(await readFile(join(creds,name),'utf8')).trim();
    const readiness=await fetcher('/personal/peer-readiness',{headers:{Authorization:'Bearer '+await secret('peer-ops-key')}});
    assert.equal(readiness.status,200);
    const state=await readiness.json();
    assert.equal(state.mode,'off');
    assert.equal(state.repliesEnabled,false);
    const {access}=await authorize(fetcher,await secret('owner-key'));
    const tools=await fetcher('/mcp',{method:'POST',headers:{Authorization:'Bearer '+access,'Content-Type':'application/json'},
      body:JSON.stringify({jsonrpc:'2.0',method:'tools/list',params:{},id:1})});
    assert.equal(tools.status,200);
    const catalog=await tools.json();
    assert.ok(catalog.result?.tools.some(x=>x.name==='record_personal_receipt'));
  } finally {
    if (api.exitCode===null && api.signalCode===null) {
      const closed=once(api,'close');
      api.kill();
      await closed;
    }
  }
});
