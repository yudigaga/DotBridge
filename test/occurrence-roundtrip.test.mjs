import assert from 'node:assert/strict';
import test from 'node:test';
import { taskResumeFixture } from './fixtures/task-resume.mjs';

const queue = 'queue_personal_proactive';
const lookup = 'get_personal_workflow_status';
const scheduleId = 'synthetic-brief-a';
const triggerTime = Math.floor(Date.now()/1000)*1000 - 15*60_000;
const scheduledFor = new Date(triggerTime).toISOString().replace('.000Z','Z');
const slot = { scheduleId, scheduledFor };
const message = { requestId:'synthetic-brief-a.001', text:'synthetic-private-result' };
const occurrence = { kind:'occurrence', ...slot };
const run = { scheduleId, runId:'synthetic-native-001' };
const nativeQuery = { kind:'schedule', ...run, platformState:'completed' };
const success = response => {
  assert.ok(response.result?.structuredContent, response.error?.message ?? response.result?.content?.[0]?.text);
  return response.result.structuredContent;
};
const denied = response => assert.ok(response.error || response.result?.isError);

async function ownerQuestion(f) {
  const source = await f.accept('合成定时任务的通知状态');
  success(await f.call('record_personal_receipt', {eventId:source.eventId}));
  return source;
}

async function observe(f, source, fields = occurrence) {
  const response = await f.call(lookup, {...source, ...fields});
  const report = success(response);
  assert.equal(report.platformReported,'unknown');
  assert.equal(report.phoneReceipt,'unknown');
  assert.equal(report.evidence,report.notification.matched ? 'trigger_occurrence' : 'unmatched');
  if (!report.notification.matched) assert.equal(report.notification.status,'unknown');
  const body = JSON.stringify(response);
  assert.doesNotMatch(body,/synthetic-|合成定时|grantId|bindingFingerprint|claimToken|outerDigest|runKey|whsec_|Bearer /u);
  assert.ok(!body.includes(source.eventId) && !body.includes(source.outerDigest));
  return report.notification;
}

async function claimOnce(f, requestId) {
  const response = await f.proactive('claim');
  assert.equal(response.status,200);
  const row = await response.json();
  assert.equal(row.requestId,requestId);
  assert.equal((await f.proactive('claim')).status,204);
  const ref = {requestId,claimToken:row.claimToken};
  assert.equal((await f.proactive('check',ref)).status,204);
  return ref;
}

test('one authorized occurrence survives a restart and reports provider acceptance without claiming a run outcome', async t => {
  const f = await taskResumeFixture(t);
  await f.subscribe(f.due);
  const tools = (await f.rpc('tools/list',{})).result.tools;
  const queryTool = tools.find(tool=>tool.name===lookup);
  const sendTool = tools.find(tool=>tool.name===queue);
  assert.ok(queryTool.inputSchema.properties.kind.enum.includes('occurrence'));
  assert.equal(queryTool.annotations.readOnlyHint,true);
  assert.deepEqual([...sendTool.inputSchema.required].sort(),['requestId','text']);
  for (const tool of [queryTool,sendTool]) {
    assert.equal(tool.inputSchema.properties.scheduledFor.type,'string');
    assert.equal(tool.inputSchema.additionalProperties,false);
  }
  const send = {...message,...slot};
  const same = {...slot,scheduledFor:new Date(triggerTime+8*3600_000).toISOString().replace('Z','+08:00')};
  const first = success(await f.call(queue,send));
  assert.equal(first.requestId,message.requestId);
  assert.equal(first.status,'queued');
  assert.equal(success(await f.call(queue,{...message,...same})).status,'queued');
  denied(await f.call(queue,{...send,requestId:'synthetic-substitute'}));
  denied(await f.call(queue,{...send,text:'different'}));
  await f.restart();
  const source = await ownerQuestion(f);
  const before = await observe(f,source,{...occurrence,...same});
  assert.equal(before.status,'queued');
  const ref = await claimOnce(f,message.requestId);
  assert.equal((await observe(f,source)).status,'pending_confirmation');
  assert.equal((await f.proactive('result',{...ref,outcome:'submitted',reason:'provider_accepted'})).status,204);
  const notification = await observe(f,source);
  assert.equal(notification.matched,true);
  assert.equal(notification.status,'submitted');
  assert.equal(notification.reason,'provider_accepted');
  assert.ok(notification.recordedAt>=notification.queuedAt);
  assert.equal(notification.queuedAt,before.queuedAt);
  assert.deepEqual(await observe(f,source),notification);
  assert.equal(await f.replyState(source.eventId),'none');
  assert.equal((await f.proactive('claim')).status,204);
});

test('legacy and native submissions cannot be retroactively marked as trigger occurrences or rebound to other scopes', async t => {
  const f = await taskResumeFixture(t);
  await f.subscribe(f.due);
  const source = await ownerQuestion(f);
  for (const args of [message,{...message,requestId:'synthetic-native',...run}]) {
    assert.equal(success(await f.call(queue,args)).status,'queued');
    const ref = await claimOnce(f,args.requestId);
    assert.equal((await f.proactive('result',{...ref,outcome:'submitted'})).status,204);
    denied(await f.call(queue,{...message,requestId:args.requestId,...slot}));
    assert.equal((await observe(f,source)).matched,false);
    assert.equal((await f.proactive('claim')).status,204);
  }
  const original = { ...message,...slot,requestId:'synthetic-stable' };
  assert.equal(success(await f.call(queue,original)).status,'queued');
  const other = await f.otherAccess();
  denied(await f.call(queue,original,other));
  denied(await f.call(lookup,{...source,...occurrence},other));
  denied(await f.call(queue,{...message,...run,requestId:original.requestId,runId:'other-run'}));
  assert.equal(success(await f.call(lookup,{...source,...nativeQuery})).notification.status,'submitted');
  for (const otherSlot of [{scheduleId:'synthetic-brief-b'}, {scheduledFor:new Date(triggerTime-86400_000).toISOString()},
    {scheduledFor:scheduledFor.replace('Z','.000001Z')}]) {
    denied(await f.call(queue,{...original,...otherSlot}));
    assert.equal((await observe(f,source,{...occurrence,...otherSlot})).matched,false);
  }
  const pending = await claimOnce(f,original.requestId);
  assert.equal((await f.proactive('result',{...pending,outcome:'pending_confirmation',reason:'network_error'})).status,204);
  await f.restart();
  assert.equal((await observe(f,source)).status,'pending_confirmation');
  assert.equal(success(await f.call(queue,original)).status,'pending_confirmation');
  assert.equal((await f.proactive('claim')).status,204);
  assert.equal(await f.replyState(source.eventId),'none');
  f.changeBinding();
  denied(await f.call(lookup,{...source,...occurrence}));
});

test('occurrence rejects mixed evidence, malformed times and unacknowledged, altered or expired owner questions', async t => {
  const f = await taskResumeFixture(t);
  await f.subscribe(f.due);
  f.holdCallback();
  const pending = await f.accept('查询合成实例');
  const query = {...pending,...occurrence};
  denied(await f.call(lookup,query));
  success(await f.call('record_personal_receipt',{eventId:pending.eventId}));
  const waiting = await f.call(lookup,query);
  f.releaseCallback();
  await f.waitForIdle();
  denied(waiting);
  assert.match(waiting.result?.content?.[0]?.text ?? waiting.error?.message ?? '',/callback_pending/);
  assert.equal((await observe(f,pending)).matched,false);
  for (const fields of [{scheduleId},{scheduledFor},{...slot,runId:run.runId},
    {...slot,platformState:'completed'},{...slot,scheduleId:''},{...slot,scheduledFor:null},
    {...slot,scheduledFor:'2025-04-06T08:00:00'},{...slot,scheduledFor:'2025-02-30T00:00:00Z'},
    {...slot,scheduledFor:'2025-04-06T00:00:00+25:00'}]) {
    denied(await f.call(queue,{...message,...fields}));
    denied(await f.call(lookup,{...pending,kind:'occurrence',...fields}));
  }
  for (const extra of [{sourceEventId:pending.eventId},{requestId:message.requestId},
    {outerDigest:'f'.repeat(64)},{kind:'schedule'},{kind:'message'}]) {
    denied(await f.call(lookup,{...query,...extra}));
  }
  for (const instant of [Date.now()+3600_000,triggerTime-86400_000]) {
    denied(await f.call(queue,{...message,...slot,scheduledFor:new Date(instant).toISOString()}));
  }
  assert.equal((await f.proactive('claim')).status,204);
  const later=Date.now()+301_000;
  const clock=t.mock.method(Date,'now',()=>later);
  try { denied(await f.call(lookup,query)); } finally { clock.mock.restore(); }
  const next = await ownerQuestion(f);
  await f.unsubscribe(f.due);
  denied(await f.call(lookup,{...next,...occurrence}));
});

test('an owner question after midnight distinguishes two days and two schedules in the same minute',async t=>{
  const realNow = Date.now.bind(Date);
  const origin = realNow();
  let at = Date.parse('2025-04-06T23:58:00+08:00');
  t.mock.method(Date,'now',()=>at+realNow()-origin);
  const f = await taskResumeFixture(t);
  await f.subscribe(f.due);
  const first = {kind:'occurrence',scheduleId,scheduledFor:'2025-04-06T23:43:00+08:00'};
  const next = {...first,scheduledFor:'2025-04-07T00:00:00+08:00'};
  const another = {...next,scheduleId:'synthetic-brief-b'};
  async function invoke(slot,requestId,outcome) {
    const {scheduleId,scheduledFor}=slot;
    const sent=success(await f.call(queue,{...message,requestId,scheduleId,scheduledFor}));
    assert.equal(sent.status,'queued');
    const permit=await claimOnce(f,requestId);
    assert.equal((await f.proactive('result',{...permit,outcome})).status,204);
  }
  await invoke(first,'synthetic-yesterday','submitted');
  at += 150_000;
  await invoke(next,'synthetic-today','rejected');
  await invoke(another,'synthetic-other','pending_confirmation');
  const source=await ownerQuestion(f);
  assert.equal((await observe(f,source,first)).status,'submitted');
  assert.equal((await observe(f,source,next)).status,'rejected');
  assert.equal((await observe(f,source,another)).status,'pending_confirmation');
  assert.equal((await f.proactive('claim')).status,204);
});
