// Share one callback across due jobs to leave room for incoming owner messages.
export const taskWakeDelay = 5 * 60_000;

const taskNotice = /^wxjob\.([a-f0-9-]+)\.(final|progress\.\d+|approval\.[a-f0-9]{64})$/u;
const watchPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$(?![\s\S])/u;

export function taskRequestId(watchId, suffix) {
  return 'wxjob.' + watchId + '.' + suffix;
}

export function taskNoticeFor(requestId) {
  const match = taskNotice.exec(requestId);
  return match && watchPattern.test(match[1]) ? { watchId: match[1], final: match[2] === 'final' } : null;
}

export function reminderCancellation(db) {
  const supersede = db.prepare(`
    UPDATE proactive_outbox SET status = 'cancelled', message_text = NULL
    WHERE status = 'queued' AND binding_fingerprint = ? AND grant_id = ?
      AND (request_id GLOB ? OR request_id GLOB ?)
  `);
  function cancelReminders(bindingFingerprint, grantId, watchId) {
    const prefix = 'wxjob.' + watchId;
    supersede.run(bindingFingerprint, grantId, prefix + '.progress.*', prefix + '.approval.*');
  }
  return cancelReminders;
}
