import { createHash } from 'node:crypto';

const runId = { type: 'string', pattern: '^[A-Za-z0-9_.:-]{1,128}$' };
export const scheduleProperties = { scheduleId: runId, runId,
  scheduledFor: { type:'string', format:'date-time', maxLength:35,
    description:'Exact timezone-qualified scheduledFor of an authorized natural trigger. Never use actual start, receipt or last_run_time. Mutually exclusive with runId.' } };
const states = ['scheduled', 'running', 'no_update', 'completed', 'failed', 'cancelled', 'requires_user_action', 'unknown'];

export const validScheduleId = value => typeof value === 'string' && /^[A-Za-z0-9_.:-]{1,128}(?![\s\S])/u.test(value);

export function scheduleKey(args) {
  if (!validScheduleId(args.scheduleId) || !validScheduleId(args.runId)) return null;
  return createHash('sha256').update(JSON.stringify([args.scheduleId, args.runId])).digest('hex');
}

// Only whole seconds go through Date. Two distinct platform fractions must not collapse to the same millisecond.
export function exactInstant(value) {
  if (typeof value !== 'string' || value.length > 35) return null;
  const match = /^(\d{4}-\d\d-\d\dT[0-2]\d:[0-5]\d:[0-5]\d)(?:\.(\d{1,9}))?(Z|[+-](?:(?:0\d|1[0-3]):[0-5]\d|14:00))(?![\s\S])/u.exec(value);
  if (!match || match[3] === '-00:00') return null;
  const [,local,fraction='',zone] = match;
  const wall = new Date(local+'Z');
  if (!Number.isFinite(wall.getTime()) || wall.toISOString().slice(0,19) !== local) return null;
  const instant = new Date(local+zone);
  if (!(instant.getTime() > 0) || instant.getUTCFullYear() > 9999) return null;
  return instant.toISOString().slice(0,19)+'.'+fraction.padEnd(9,'0')+'Z';
}

export function occurrenceKey({scheduleId,scheduledFor}, now) {
  const instant = exactInstant(scheduledFor);
  if (!validScheduleId(scheduleId) || !instant) return null;
  if (now !== undefined) {
    const current = exactInstant(new Date(now).toISOString());
    const previousDay = exactInstant(new Date(now - 86_400_000).toISOString());
    if (!current || instant > current || instant <= previousDay) return null;
  }
  return createHash('sha256').update(JSON.stringify(['dotbridge-trigger-v1',scheduleId,instant])).digest('hex');
}

export function workflowTool(base) {
  return {
    ...base, name: 'get_personal_workflow_status',
    description: 'Use an acknowledged signed owner question. For message, look up the previous text or its exact sourceEventId. For schedule use scheduleId, native runId and platformState. For occurrence use only scheduleId and exact scheduledFor. A caller-recorded trigger does not establish a native run, terminal state or phone receipt. Never resubmit.',
    inputSchema: { ...base.inputSchema, required: [...base.inputSchema.required, 'kind'],
      properties: { ...base.inputSchema.properties, kind: { type: 'string', enum: ['message','schedule','occurrence'] },
        sourceEventId: base.inputSchema.properties.eventId, ...scheduleProperties,
        platformState: { type: 'string', enum: states } } },
  };
}

export function validWorkflowQuery(args) {
  const keys = ['kind','outerDigest','eventId'];
  if (args.kind === 'message') {
    if ('sourceEventId' in args) keys.push('sourceEventId');
  } else if (args.kind === 'schedule' && scheduleKey(args) && states.includes(args.platformState)) {
    keys.push('scheduleId','runId','platformState');
  } else if (args.kind === 'occurrence' && occurrenceKey(args)) {
    keys.push('scheduleId','scheduledFor');
  } else return false;
  return Object.keys(args).length === keys.length && keys.every(key => Object.hasOwn(args, key));
}

export function messageTimeline(row, delivery) {
  if (!row) return { matched: false };
  const elapsed = at => at == null || at < row.occurred_at ? null : at - row.occurred_at;
  const timestamps = { inbound: row.occurred_at, accepted: row.accepted_at, callback: row.callback_at,
    receipt: row.receipt_at, reply: row.reply_at, registered: row.created_at, bound: row.bound_at,
    started: row.started_at, progress: row.progress_at, finished: row.finished_at, notification: delivery?.recordedAt ?? null };
  return { matched: true, timestamps,
    elapsedMs: Object.fromEntries(Object.entries(timestamps).map(([k,v]) => [k, elapsed(v)])),
    callback: row.event_state, receipt: Boolean(row.received), reply: row.reply_state,
    task: row.state, notification: delivery?.status ?? 'unknown', reason: delivery?.reason ?? null,
    phoneReceipt: 'unknown' };
}
