import { createHash } from 'node:crypto';
import { exactInstant, occurrenceKey, scheduleKey, validScheduleId } from '../../runtime/workflow-status.mjs';

const states = new Map([['in_progress','running'],['completed','completed'],['failed','failed'],['no_update','no_update']]);
const queue = 'queue_personal_proactive';
const query = 'get_personal_workflow_status';

function payload(result) {
  if (result?.isError) return null;
  const body = result?.structuredContent;
  if (body?.isError) return null;
  return body?.structuredContent ?? body;
}

// Select a platform run by its immutable ID or exact scheduled instant. Never use the nearest result.
export async function readScheduledRun(callTool,{scheduleId,runId,scheduledFor}) {
  const instant = exactInstant(scheduledFor);
  if (!validScheduleId(scheduleId) || (runId !== undefined && !validScheduleId(runId)) ||
      (runId === undefined) === (scheduledFor === undefined) ||
      scheduledFor !== undefined && !instant) return null;
  const page = payload(await callTool('automations_peek',{jawbone_id:scheduleId,include_recent_runs:true}));
  if (page?.status === 'ERROR' || !Array.isArray(page?.automations)) return null;
  const tasks = page.automations.filter(t=>t.id === scheduleId);
  if (tasks.length !== 1) return null;
  const [task] = tasks;
  const details = task.run_details;
  const schedule = {enabled:task.is_enabled===true, scheduleStatus:task.schedule_status ?? 'unknown',
    nextRunAt:task.is_enabled && task.schedule_status==='active' ? task.next_run_time ?? null : null};
  const history = details?.run_history?.runs ?? [];
  if (!Array.isArray(history)) return null;
  const records = new Map();
  for (const row of [...history, ...(details?.last_run ? [details.last_run] : [])]) {
    const at = exactInstant(row?.scheduled_for);
    if (!at || !validScheduleId(row.id) || !states.has(row.recorded_status)) return null;
    const previous = records.get(row.id);
    if (previous && (previous.recorded_status !== row.recorded_status || previous.at !== at)) return null;
    const record = {id:row.id,at,recorded_status:row.recorded_status};
    for (const field of ['started_at','completed_at']) {
      const old = previous?.[field];
      const value = row[field];
      if (value != null && (!exactInstant(value) || old != null && exactInstant(old) !== exactInstant(value))) return null;
      record[field] = value ?? old;
    }
    records.set(row.id,record);
  }
  const latest = details?.latest_result;
  if (latest?.run_id && latest.scheduled_for !== undefined) {
    const at = exactInstant(latest.scheduled_for);
    if (!at || !validScheduleId(latest.run_id) || latest.completed_at != null && !exactInstant(latest.completed_at)) return null;
    const known = records.get(latest.run_id);
    if (known && known.at !== at) return null;
    // A result supplies a native ID, but only a recorded run supplies a terminal status.
    if (!known) records.set(latest.run_id,{id:latest.run_id,at,completed_at:latest.completed_at});
  }
  const hits = [...records.values()].filter(row=>runId !== undefined ? row.id===runId : row.at===instant);
  if (hits.length !== 1) return {...schedule,matched:false,reason:hits.length ? 'ambiguous' : 'no_record'};
  const [run] = hits;
  const requiresAction = latest?.run_id === run.id && latest.requires_user_action === true;
  return {...schedule,matched:true,scheduleId,runId:run.id,startedAt:run.started_at ?? null,completedAt:run.completed_at ?? null,
    platformState:requiresAction?'requires_user_action':states.get(run.recorded_status) ?? 'unknown'};
}

export async function reconcileScheduledRun(callTool,selector,{eventId,outerDigest},tools=[]) {
  const run = await readScheduledRun(callTool,selector);
  if (!run || run.reason === 'ambiguous') return run;
  const {scheduleId,runId,platformState,...timing} = run;
  let native = run;
  if (run.matched) {
    const response = payload(await callTool(query,{eventId,outerDigest,kind:'schedule',scheduleId,runId,platformState}));
    if (!response?.notification) return null;
    const linked = response.notification.matched === true;
    native = {...timing,...response,matched:linked,nativeRunMatched:linked,
      evidence:linked ? 'native_run' : 'unmatched',phoneReceipt:'unknown'};
    if (linked) return native;
  }
  const props = properties(tools,query);
  if (!selector.scheduledFor || !props?.scheduledFor || !props.kind?.enum?.includes('occurrence')) return native;
  const receipt = payload(await callTool(query,{eventId,outerDigest,kind:'occurrence',
    scheduleId:selector.scheduleId,scheduledFor:selector.scheduledFor}));
  if (!receipt?.notification) return null;
  if (!receipt.notification.matched) return run.matched ? native : {...run,
    nativeRunMatched:false,evidence:'unmatched',platformReported:'unknown',phoneReceipt:'unknown',
    notification:{matched:false,status:'unknown'}};
  if (receipt.evidence !== 'trigger_occurrence' || receipt.source !== 'authorized_caller') return null;
  return {enabled:run.enabled,scheduleStatus:run.scheduleStatus,nextRunAt:run.nextRunAt,
    matched:true,evidence:'trigger_occurrence',source:'authorized_caller',nativeRunMatched:false,
    platformReported:'unknown',phoneReceipt:'unknown',notification:receipt.notification};
}

function properties(tools,name) {
  const matches = tools.filter(t=>t.name===name);
  return matches.length===1 ? matches[0].inputSchema?.properties : undefined;
}

// The host supplies the authenticated current invocation, separately from any message or tool arguments.
export async function prepareCurrentNotification(readCurrentTrigger,tools,{scheduleId,requestId,text}) {
  if (typeof readCurrentTrigger !== 'function' || !validScheduleId(scheduleId) ||
      !validScheduleId(requestId) || requestId.startsWith('wxjob.') ||
      typeof text !== 'string' || !text.isWellFormed() || !text.trim() || Buffer.byteLength(text)>4096) return null;
  const trigger = await readCurrentTrigger();
  if (trigger?.type !== 'automationTriggered' || trigger.id !== scheduleId ||
      Object.keys(trigger).some(k=>!['type','id','scheduledFor','runId'].includes(k))) return null;
  if (trigger.scheduledFor != null && !occurrenceKey({scheduleId,scheduledFor:trigger.scheduledFor},Date.now())) return null;
  const props = properties(tools,queue);
  if (!props?.requestId || !props.text) return null;
  const args = {requestId,text};
  if (trigger.runId != null) {
    if (!validScheduleId(trigger.runId) || [scheduleId,requestId].includes(trigger.runId) || exactInstant(trigger.runId)) return null;
    if (props.scheduleId && props.runId) Object.assign(args,{scheduleId,runId:trigger.runId});
  } else if (props.scheduleId && props.scheduledFor && trigger.scheduledFor != null) {
    Object.assign(args,{scheduleId,scheduledFor:trigger.scheduledFor});
  }
  return {name:queue,arguments:args};
}

export function scheduledNotification({scheduleId,runId,requestId},text) {
  const runKey = scheduleKey({scheduleId,runId});
  if (!runKey || typeof text !== 'string' || !text.trim() || Buffer.byteLength(text)>4096) return null;
  if (requestId === undefined) requestId = 'scheduled.'+createHash('sha256').update('dotbridge-run-v1\n'+runKey).digest('hex');
  if (!validScheduleId(requestId) || requestId.startsWith('wxjob.')) return null;
  return {name:queue,arguments:{scheduleId,runId,requestId,text}};
}
