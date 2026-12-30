export const taskActions = {
  list: ["eventId", "outerDigest"],
  open: ["eventId", "outerDigest", "projectId", "threadId", "reportEveryMinutes"],
  ask: ["eventId", "outerDigest", "projectId", "threadId", "reportEveryMinutes", "scopeDigest", "text"],
  confirm: ["eventId", "outerDigest", "watchId", "scopeDigest"],
  cancel: ["eventId", "outerDigest", "watchId", "scopeDigest"],
  bind: ["watchId", "turnId"],
  claim: ["watchId", "wakeId"],
  status: ["watchId"],
  schedule: ["watchId", "eventId", "outerDigest", "reportEveryMinutes"],
  progress: ["watchId", "turnId", "phase", "text"],
  finish: ["watchId", "turnId", "status", "text"]
};
export const terminalStates = ["completed", "failed", "interrupted", "blocked", "cancelled"];
export const hostIdPattern = "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$";
export const hostIdentifier = value => typeof value === "string" && value.length === 36 && new RegExp(hostIdPattern).test(value);

export function watchView(row) {
  return { watchId: row.watch_id, marker: "wxjob-" + row.watch_id, projectId: row.project_id, threadId: row.thread_id,
    turnId: row.turn_id, state: row.state, reportEveryMinutes: row.report_minutes, createdAt: row.created_at,
    expiresAt: row.expires_at, lastReport: row.last_report, nextReportAt: row.report_at };
}

export function parseTaskDecision(text, outerText, itemReference) {
  if (/^(?:取消)?确认(?:$|\s*[+#-]?\p{N})/u.test(text.trim())) {
    const match = itemReference === void 0 && text === outerText &&
      /^(确认|取消确认) ([1-9]\d*)$(?![\s\S])/u.exec(outerText);
    return match && Number.isSafeInteger(Number(match[2]))
      ? { action: match[1] === "确认" ? "confirm" : "cancel", number: Number(match[2]) } : {};
  }
}

export function formatQuestion(text, expiresAt, number) {
  const deadline = new Intl.DateTimeFormat("zh-CN", { timeZone: "Asia/Shanghai", hourCycle: "h23",
    hour: "2-digit", minute: "2-digit", second: "2-digit" }).format(expiresAt);
  return text + "\n请在北京时间 " + deadline + " 前直接回复“确认 " + number + "”或“取消确认 " + number + "”。";
}
