import test from 'node:test';
import assert from 'node:assert/strict';
import { readScheduledRun,reconcileScheduledRun,scheduledNotification } from '../host/dot/scheduled-run.mjs';

const scheduleId = 'fixture-clock';
const item = {id:'run-1',recorded_status:'completed',scheduled_for:'2026-12-29T02:00:00Z',
  started_at:'2026-12-29T02:00:05Z',completed_at:'2026-12-29T02:00:10Z'};
const selector = {scheduleId,scheduledFor:'2026-12-29T10:00:00+08:00'};
const source = {eventId:'fixture',outerDigest:'digest'};
const peek = (runs,extra={}) => ({structuredContent:{automations:[{id:scheduleId,is_enabled:true,
  prompt:'sensitive',schedule_status:'active',next_run_time:'2026-12-30T02:00:00Z',
  run_details:{run_history:{runs},latest_result:{run_id:'other',content_text:'sensitive',requires_user_action:true},...extra}}]}});

test('exact scheduled run uses read-only APIs and does not substitute the latest result',async ()=>{
  const calls=[];
  const result = await reconcileScheduledRun(async (name,args)=>{
    calls.push(name);
    if (name==='automations_peek') {
      assert.deepEqual(args,{jawbone_id:scheduleId,include_recent_runs:true});
      return peek([item],{last_run:item});
    }
    assert.deepEqual(args,{...source,scheduleId,kind:'schedule',platformState:'completed',runId:item.id});
    return {structuredContent:{notification:{matched:false,status:'unknown'},phoneReceipt:'unknown'}};
  },selector,source);
  assert.deepEqual(calls,['automations_peek','get_personal_workflow_status']);
  assert.equal(result.notification.status,'unknown');
  assert.equal(result.nextRunAt,'2026-12-30T02:00:00Z');
  assert.doesNotMatch(JSON.stringify(result),/sensitive|run-1|digest/);
});

test('a missing, ambiguous or conflicting scheduled run does not select a notification',async ()=>{
  assert.equal((await readScheduledRun(()=>peek([]),selector)).reason,'no_record');
  assert.equal((await readScheduledRun(()=>peek([item,{...item,id:'run-2'}]),selector)).reason,'ambiguous');
  assert.equal(await readScheduledRun(()=>peek([item,{...item,recorded_status:'failed'}]),selector),null);
  const action=await readScheduledRun(()=>peek([item],{latest_result:{run_id:item.id,requires_user_action:true}}),
    {scheduleId,runId:item.id});
  assert.equal(action.platformState,'requires_user_action');
  const first=scheduledNotification(action,'fixture');
  assert.equal(first.arguments.requestId,scheduledNotification(action,'different').arguments.requestId);
  assert.notEqual(first.arguments.requestId,scheduledNotification({...action,runId:'next'},'fixture').arguments.requestId);
  assert.equal(scheduledNotification({},'fixture'),null);
});
