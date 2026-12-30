import assert from 'node:assert/strict';
import test from 'node:test';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { DatabaseSync } from 'node:sqlite';
import { createProactiveOutbox } from '../runtime/proactive-outbox.mjs';
import { occurrenceKey, scheduleKey } from '../runtime/workflow-status.mjs';

const grantId='syntheticgrant01';
const bindingFingerprint='b'.repeat(64);
const key = {scheduleId:'synthetic-morning',scheduledFor:'2027-01-01T00:00:00.002300Z'};
const base = {bindingFingerprint,grantId,runKey:occurrenceKey(key)};
const one = {...base,requestId:'original-synthetic-01',text:'private sample'};

function setup(t) {
  const dir=mkdtempSync(join(tmpdir(),'dotbridge-scope-'));
  let time=Date.parse('2027-01-01T00:14:45Z');
  const filename=join(dir,'proactive.sqlite');
  const args={now:()=>time};
  const box=createProactiveOutbox(filename,args);
  const db=new DatabaseSync(filename);
  t.after(()=>{db.close();box.close();rmSync(dir,{force:true,recursive:true});});
  return {box,db,filename,advance:ms=>{time+=ms}};
}

test('occurrence lookup isolates the actual grant and binding and performs no database write',t=>{
  const {box,db,filename,advance}=setup(t);
  assert.equal(box.enqueue(one).status,'queued');
  assert.equal(box.scheduleStatus(base).matched,true);
  for (const different of [{grantId:'syntheticgrant02'},{bindingFingerprint:'c'.repeat(64)},
    {runKey:scheduleKey({scheduleId:key.scheduleId,runId:'synthetic-run'})}]) {
    assert.deepEqual(box.scheduleStatus({...base,...different}),{matched:false,status:'unknown'});
    assert.equal(box.enqueue({...one,...different}).status,'conflict');
  }
  const oldData=readFileSync(filename);
  assert.equal(oldData.includes(Buffer.from(key.scheduleId)),false);
  assert.equal(oldData.includes(Buffer.from(key.scheduledFor)),false);
  const version=()=>db.prepare('PRAGMA data_version').get().data_version;
  const before=version();
  advance(301_000);
  assert.equal(box.scheduleStatus(base).status,'expired');
  assert.equal(version(),before);
  assert.equal(db.prepare('SELECT status FROM proactive_outbox').get().status,'queued');
  assert.deepEqual(readFileSync(filename),oldData);
  assert.equal(box.claim(bindingFingerprint),null);
  assert.equal(box.scheduleStatus(base).status,'expired');
});

test('a failed association rolls back the send, and an inconsistent scope can never produce a match',t=>{
  const {box,db}=setup(t);
  db.exec("CREATE TRIGGER fail_link BEFORE INSERT ON proactive_schedule_runs BEGIN SELECT RAISE(ABORT,'fixture_link_failure'); END");
  assert.throws(()=>box.enqueue(one),/fixture_link_failure/);
  assert.equal(db.prepare('SELECT count(*) n FROM proactive_outbox').get().n,0);
  assert.equal(box.claim(bindingFingerprint),null);
  db.exec('DROP TRIGGER fail_link');
  assert.equal(box.enqueue(one).status,'queued');
  db.prepare('UPDATE proactive_schedule_runs SET grant_id=?').run('syntheticgrant03');
  assert.equal(box.scheduleStatus(base).matched,false);
  assert.equal(box.scheduleStatus({...base,grantId:'syntheticgrant03'}).matched,false);
});
