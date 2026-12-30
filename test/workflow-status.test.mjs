import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { taskResumeFixture } from './fixtures/task-resume.mjs';

const ok = reply => {
  assert.ok(reply.result?.structuredContent,reply.error?.message ?? reply.result?.content?.[0]?.text);
  return reply.result.structuredContent;
};
const denied = reply => assert.ok(reply.error || reply.result?.isError);
const tool = 'get_personal_workflow_status';
async function receive(f,text) {
  const source = await f.accept(text);
  ok(await f.call('record_personal_receipt',{ eventId:source.eventId }));
  return source;
}

test('an acknowledged query can trace one complete owner task after restart without disclosing content',async t=>{
  const f = await taskResumeFixture(t);
  await f.subscribe(f.due);
  const src = await receive(f,'不公开的原件名');
  assert.deepEqual(ok(await f.call(tool,{ ...src, kind:'message' })),{matched:false});
  const job = ok(await f.track({action:'open',...src,projectId:randomUUID(),threadId:randomUUID(),reportEveryMinutes:0}));
  const ref = {watchId:job.watchId,turnId:randomUUID()};
  ok(await f.track({action:'bind',...ref}));
  ok(await f.track({action:'progress',phase:'started',...ref,text:'开始核实'}));
  ok(await f.track({action:'finish',...ref,status:'completed',text:'已结束'}));
  await f.restart();
  const q = await f.accept('刚才的任务到了哪里');
  const args = {...q,kind:'message'};
  denied(await f.call(tool,args));
  ok(await f.call('record_personal_receipt',{eventId:q.eventId}));
  const snapshot = ok(await f.call(tool,args));
  assert.equal(snapshot.notification,'queued');
  assert.equal(snapshot.phoneReceipt,'unknown');
  assert.equal(snapshot.task,'completed');
  assert.equal(snapshot.callback,'accepted');
  for (const key of ['inbound','accepted','callback','receipt','registered','bound','started','finished'])
    assert.ok(Number.isSafeInteger(snapshot.elapsedMs[key]),key);
  assert.equal(snapshot.timestamps.reply,null);
  assert.doesNotMatch(JSON.stringify(snapshot),/原件|watchId|threadId|grant|scope|核实/);
  assert.deepEqual(ok(await f.call(tool,{...args,sourceEventId:src.eventId})),snapshot);
  assert.deepEqual(ok(await f.call(tool,{...args,sourceEventId:q.eventId})),{matched:false});
  denied(await f.call(tool,{...args,outerDigest:'0'.repeat(64)}));
  denied(await f.call(tool,args,await f.otherAccess()));
});

test('a scheduled run binds once to an immutable send across restart and reports missing evidence honestly',async t=>{
  const f = await taskResumeFixture(t);
  await f.subscribe(f.due);
  const src = await receive(f,'查早报');
  const ids = {scheduleId:'morning',runId:'run-a'};
  const query = {...src,...ids,kind:'schedule',platformState:'failed'};
  const unknown = ok(await f.call(tool,query));
  assert.equal(unknown.platformReported,'failed');
  assert.equal(unknown.notification.matched,false);
  const send = {...ids,requestId:'morning.run-a',text:'合成早报'};
  const queue = value=>f.call('queue_personal_proactive',value);
  denied(await queue({...send,runId:''}));
  assert.equal(ok(await queue(send)).status,'queued');
  await f.restart();
  denied(await queue({...send,requestId:'other'}));
  denied(await queue({...send,runId:'other'}));
  assert.equal(ok(await queue(send)).status,'queued');
  const {requestId,claimToken} = await (await f.proactive('claim')).json();
  assert.equal((await f.proactive('check',{requestId,claimToken})).status,204);
  assert.equal(ok(await f.call(tool,query)).notification.status,'pending_confirmation');
  assert.equal((await f.proactive('result',{requestId,claimToken,outcome:'submitted',reason:'provider_accepted'})).status,204);
  const final = ok(await f.call(tool,{...query,platformState:'completed'}));
  assert.equal(final.notification.status,'submitted');
  assert.ok(final.notification.recordedAt>=final.notification.queuedAt);
  assert.equal(final.phoneReceipt,'unknown');
  assert.equal((await f.proactive('claim')).status,204);
  assert.doesNotMatch(JSON.stringify(final),/早报|morning|run-a/);
});
