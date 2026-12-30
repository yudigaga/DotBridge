import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import { readScheduledRun, reconcileScheduledRun, prepareCurrentNotification, scheduledNotification } from '../host/dot/scheduled-run.mjs';
import { scheduleKey, occurrenceKey, exactInstant } from '../runtime/workflow-status.mjs';
import { taskResumeFixture } from './fixtures/task-resume.mjs';

const scheduleId = 'test-morning';
const selector = {scheduleId,scheduledFor:'2026-12-31T08:00:00+08:00'};
const stamp = '2026-12-31T00:00:00Z';
const run = {id:'test-native',recorded_status:'completed',scheduled_for:stamp};
const req = {scheduleId,requestId:'test-original-morning',text:'fixture-private'};
const notice = {type:'automationTriggered',id:scheduleId,scheduledFor:stamp};
const queue = 'queue_personal_proactive';
const query = 'get_personal_workflow_status';
const clock = Date.parse('2026-12-31T00:14:45.428Z');
const peek = details=>({structuredContent:{automations:[{
  id:scheduleId,is_enabled:true,schedule_status:'active',last_run_time:'2026-12-31T00:14:13.277750Z',
  next_run_time:'2027-01-01T00:00:00Z',run_details:{last_run:null,latest_result:null,
    run_history:{runs:[],has_more:false,coverage_note:'some successful runs are omitted'},...details},
}]}});
const fieldList = names=>[{ name:queue,
  inputSchema:{properties:Object.fromEntries(names.map(name=>[name,{type:'string'}]))} }];
const legacy = fieldList(['requestId','text']);
const native = fieldList(['requestId','text','scheduleId','runId']);
const enhanced = fieldList(['requestId','text','scheduleId','runId','scheduledFor']);

test('the original run key is stable and the occurrence key is exact and disjoint',()=>{
  assert.equal(scheduleKey({scheduleId,runId:stamp}),
    createHash('sha256').update(JSON.stringify([scheduleId,stamp])).digest('hex'));
  assert.notEqual(scheduleKey({scheduleId,runId:stamp}),occurrenceKey(selector));
  for (const t of [stamp,stamp.replace('Z','.000000Z'),'2026-12-30T17:00:00-07:00'])
    assert.equal(occurrenceKey({...selector,scheduledFor:t}),occurrenceKey(selector));
  for (const t of [null,0,[],'', '2026-02-29T00:00:00Z','2026-02-31T00:00:00Z',
    '2026-12-30T24:00:00Z','2026-12-31T00:00:00','2026-12-31','2026-12-31T00:00:00-00:00',
    '2026-12-31T00:00:00+14:01',stamp+'\n',stamp.replace('Z','.1234567890Z')])
    assert.equal(exactInstant(t),null);
  const later = {...selector,scheduledFor:'2026-12-31T00:00:00.000000001Z'};
  assert.notEqual(occurrenceKey(later),occurrenceKey(selector));
  assert.equal(occurrenceKey(later,Date.parse(stamp)),null);
  assert.equal(occurrenceKey(selector,Date.parse(stamp)+86400000),null);
  assert.equal(occurrenceKey(selector,clock),occurrenceKey(selector));
});

test('a trusted active notice selects one supported argument set and never substitutes an ID',async t=>{
  t.mock.method(Date,'now',()=>clock);
  const make=(event,tools=enhanced,job=req)=>prepareCurrentNotification(()=>event,tools,job);
  const oldArgs={requestId:req.requestId,text:req.text};
  assert.deepEqual((await make(notice,native)).arguments,oldArgs);
  assert.deepEqual((await make(notice,legacy)).arguments,oldArgs);
  assert.deepEqual((await make({...notice,scheduledFor:undefined})).arguments,oldArgs);
  assert.deepEqual((await make(notice)).arguments,{...req,scheduledFor:stamp});
  const official=await make({...notice,runId:run.id});
  assert.deepEqual(official.arguments,{...req,runId:run.id});
  assert.deepEqual(scheduledNotification({...req,runId:run.id},req.text),official);
  for(const event of [null,{...notice,id:'test-other'}, {...notice,type:'manual'},
    {...notice,type:'quoted'}, {...notice,runId:''}, {...notice,runId:stamp}, {...notice,runId:req.requestId},
    {...notice,runId:scheduleId}, {...notice,scheduledFor:'tomorrow'},
    {...notice,scheduledFor:'2026-12-31T01:00:00Z'}]) assert.equal(await make(event),null);
  assert.equal(await make(notice,[]),null);
  for(const tools of [legacy,native,enhanced]) {
    assert.equal(await make({...notice,runId:run.id,scheduledFor:'2026-12-31T01:00:00Z'},tools),null);
    assert.equal(await make({...notice,scheduledFor:'2026-12-29T00:00:00Z'},tools),null);
    assert.equal(await make({...notice,runId:'2026-12-31T00:00:00.000Z'},tools),null);
    assert.equal(await make({...notice,manual:true},tools),null);
    assert.equal(await make({...notice,replay:true},tools),null);
  }
  assert.equal(await make(notice,enhanced,{...req,requestId:'wxjob.invalid'}),null);
  assert.equal(await prepareCurrentNotification(notice,enhanced,req),null);
});

test('latest_result may supply an exact native ID but cannot supply a terminal state',async()=>{
  const latest_result={run_id:run.id,scheduled_for:stamp,completed_at:stamp,content_text:'private',is_failure_message:true};
  const read=details=>readScheduledRun(()=>peek(details),selector);
  const inferred=await read({latest_result});
  assert.equal(inferred.runId,run.id);
  assert.equal(inferred.platformState,'unknown');
  assert.doesNotMatch(JSON.stringify(inferred),/private/);
  assert.equal((await read({latest_result,last_run:run})).platformState,'completed');
  const known = {...run,started_at:stamp,completed_at:stamp};
  for(const field of ['started_at','completed_at']) {
    const changed={...known,[field]:'2026-12-31T00:00:00.000001Z'};
    assert.equal(await read({last_run:changed,run_history:{runs:[known]}}),null);
  }
  assert.equal((await read({last_run:run,run_history:{runs:[known]}})).startedAt,stamp);
  assert.equal(await read({last_run:run,latest_result:{...latest_result,scheduled_for:'2026-12-31T00:00:01Z'}}),null);
  assert.equal((await read({latest_result,last_run:{...run,id:'other'}})).reason,'ambiguous');
  assert.equal((await read({last_run:{...run,scheduled_for:stamp.replace('Z','.000001Z')}})).matched,false);
  assert.equal((await read({})).reason,'no_record');
  assert.equal(await readScheduledRun(()=>({structuredContent:{structuredContent:{status:'ERROR'}}}),selector),null);
});

test('empty history can resolve an exact recorded trigger through the authenticated MCP route without sending again',async t=>{
  const realNow=Date.now.bind(Date);
  const offset=clock-realNow();
  t.mock.method(Date,'now',()=>realNow()+offset);
  const f=await taskResumeFixture(t);
  await f.subscribe(f.due);
  const {tools}=(await f.rpc('tools/list',{})).result;
  const action=await prepareCurrentNotification(()=>notice,tools,req);
  assert.equal(action.name,queue);
  assert.deepEqual(action.arguments,{...req,scheduledFor:stamp});
  assert.equal((await f.call(action.name,action.arguments)).result.structuredContent.status,'queued');
  const {requestId,claimToken}=await (await f.proactive('claim')).json();
  assert.equal(requestId,req.requestId);
  assert.equal((await f.proactive('check',{requestId,claimToken})).status,204);
  assert.equal((await f.proactive('result',{requestId,claimToken,outcome:'submitted',reason:'provider_status_absent',
    providerReceiptDigest:'a'.repeat(64)})).status,204);
  await f.restart();
  const source=await f.accept('只读核对本次合成通知');
  const visits=[];
  let details={};
  const callTool=async(name,args)=>{
    visits.push(name);
    if (name==='automations_peek') return {structuredContent:peek(details)};
    assert.equal(name,query);
    return (await f.call(name,args)).result;
  };
  const lookup=()=>reconcileScheduledRun(callTool,selector,source,tools);
  assert.equal(await lookup(),null);
  await f.call('record_personal_receipt',{eventId:source.eventId});
  const receipt=await lookup();
  assert.equal(receipt.evidence,'trigger_occurrence');
  assert.equal(receipt.nativeRunMatched,false);
  assert.equal(receipt.notification.status,'submitted');
  assert.equal(receipt.notification.reason,'provider_status_absent');
  assert.equal(receipt.platformReported,'unknown');
  assert.equal(receipt.phoneReceipt,'unknown');
  assert.doesNotMatch(JSON.stringify(receipt),/test-morning|test-original|fixture-private|providerReceiptDigest|outerDigest/);
  // A run discovered later cannot retrospectively claim this notification.
  details={last_run:run};
  assert.deepEqual(await lookup(),receipt);
  details={last_run:run,run_history:{runs:[{...run,id:'different'}]}};
  assert.equal((await lookup()).reason,'ambiguous');
  details={};
  const oldRead=await reconcileScheduledRun(callTool,selector,source,[]);
  assert.equal(oldRead.reason,'no_record');
  const missing=await reconcileScheduledRun(callTool,{scheduleId,scheduledFor:'2026-12-30T00:00:00Z'},source,tools);
  assert.equal(missing.evidence,'unmatched');
  assert.deepEqual(missing.notification,{matched:false,status:'unknown'});
  assert.equal(missing.platformReported,'unknown');
  assert.equal(missing.phoneReceipt,'unknown');
  assert.equal((await f.proactive('claim')).status,204);
  assert.equal(visits.includes(queue),false);
  assert.equal(await f.replyState(source.eventId),'none');
});
