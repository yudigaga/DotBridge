import assert from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';
import test from 'node:test';
import { IlinkSendError } from '../offline/ilink/reply-diagnostics.js';
import { dueEvent, taskResumeFixture } from './fixtures/task-resume.mjs';
import { eventName } from './fixtures/standalone-https.mjs';

const testOptions = { timeout: 45_000 };

function success(result) {
  assert.ok(!result.error && !result.result?.isError && result.result?.structuredContent,
    result.error?.message ?? result.result?.content?.[0]?.text);
  return result.result.structuredContent;
}

function denied(result) {
  assert.ok(result.error || result.result?.isError === true, 'Unauthorized tracking operation unexpectedly succeeded');
}

async function request(f, reportEveryMinutes = 10) {
  const source = await f.accept('请核对这个合成项目的进度，完成后给我结果');
  return { action: 'open', ...source, projectId: randomUUID(), threadId: randomUUID(), reportEveryMinutes };
}

async function acknowledge(f, { eventId }) {
  const receipt = success(await f.call('record_personal_receipt', { eventId }));
  assert.deepEqual(receipt, { eventId, outcome: 'receipt_recorded' });
}

async function follow(f, interval) {
  const open = await request(f, interval);
  await acknowledge(f, open);
  const { watchId } = success(await f.track(open));
  const turnId = randomUUID();
  success(await f.track({ action: 'bind', watchId, turnId }));
  return { watchId, turnId };
}

test('separate signed task events survive restart, expire unclaimed wakes and deliver one final result', testOptions, async t => {
  const f = await taskResumeFixture(t);
  const events = await f.rpc('events/list', {});
  assert.deepEqual(events.result.events.map(item => item.name).sort(), [eventName, dueEvent].sort());
  assert.ok((await f.rpc('tools/list', {})).result.tools.some(tool => tool.name === 'track_personal_task'));
  await f.subscribe(f.due);
  assert.notEqual(f.due.id, f.ordinary.id);
  assert.equal(f.ordinary.verifications, 1);
  assert.equal(f.due.verifications, 1);
  const open = await request(f);
  denied(await f.track(open));
  await acknowledge(f, open);
  denied(await f.track({ ...open, outerDigest: '0'.repeat(64) }));
  for (const reportEveryMinutes of [-1, 1, 5.5, 1441]) denied(await f.track({ ...open, reportEveryMinutes }));
  const { watchId, marker, created } = success(await f.track(open));
  assert.ok(watchId && marker && created);
  const repeat = success(await f.track(open));
  assert.equal(repeat.created, false);
  assert.equal(repeat.watchId, watchId);
  assert.equal(repeat.marker, marker);
  denied(await f.track({ ...open, threadId: randomUUID() }));
  denied(await f.track({ ...open, projectId: randomUUID() }));
  const turnId = randomUUID();
  const bind = { action: 'bind', watchId, turnId };
  denied(await f.track({ action: 'finish', watchId, turnId: null, status: 'completed', text: '禁止未绑定即完成' }));
  success(await f.track(bind));
  denied(await f.track({ ...bind, turnId: randomUUID() }));
  await f.subscribe(f.ordinary);
  await f.rotateDueKey();
  assert.equal(f.due.verifications, 2);
  await f.restart();
  const state = success(await f.track({ action: 'status', watchId }));
  assert.equal(state.state, 'active');
  assert.equal(state.marker, marker);
  assert.equal(state.projectId, open.projectId);
  assert.equal(state.threadId, open.threadId);
  assert.equal(state.turnId, turnId);
  assert.equal(state.reportEveryMinutes, 10);

  await f.dueNow(watchId);
  const first = await f.nextWake(0);
  assert.equal(first.data.watchId, watchId);
  assert.notEqual(first.data.wakeId, open.eventId);
  await f.waitForIdle();
  assert.equal(success(await f.track({ action: 'status', watchId })).state, 'active');
  denied(await f.call('record_personal_receipt', { eventId: first.eventId }));
  denied(await f.call('queue_personal_reply', { eventId: first.eventId, text: 'invalid' }));
  await f.overdueWithinThrottle(watchId);
  await f.waitForIdle();
  assert.equal(f.due.deliveries.length, 1);
  await f.dueNow(watchId);
  const second = await f.nextWake(1);
  assert.equal(second.data.watchId, watchId);
  assert.notEqual(second.data.wakeId, first.data.wakeId);
  await f.waitForIdle();
  denied(await f.track({ action: 'claim', ...first.data }));
  denied(await f.track({ action: 'claim', ...second.data, watchId: randomUUID() }));
  const claims = await Promise.all([f.track({ action: 'claim', ...second.data }), f.track({ action: 'claim', ...second.data })]);
  assert.equal(claims.filter(reply => reply.result?.structuredContent?.turnId === turnId).length, 1);
  assert.equal(claims.filter(reply => reply.result?.isError).length, 1);
  const claim = success(claims.find(reply => reply.result?.structuredContent?.turnId === turnId));
  assert.equal(claim.marker, marker);
  assert.equal(claim.threadId, open.threadId);
  assert.equal(claim.projectId, open.projectId);
  const finish = { action: 'finish', watchId, turnId, status: 'completed', text: '合成项目核对完成。' };
  denied(await f.track({ ...finish, turnId: randomUUID() }));
  assert.equal((await f.proactive('claim')).status, 204);
  const finals = await Promise.all([f.track(finish), f.track(finish)]);
  for (const final of finals) assert.equal(success(final).state, 'completed');
  assert.equal(finals.filter(final => success(final).duplicate === true).length, 1);
  const sent = await f.proactive('claim');
  assert.equal(sent.status, 200);
  const { requestId, claimToken, text } = await sent.json();
  assert.equal(requestId, 'wxjob.' + watchId + '.final');
  assert.equal(text, finish.text);
  const ref = { requestId, claimToken };
  assert.equal((await f.proactive('check', ref)).status, 204);
  assert.equal((await f.proactive('result', { ...ref, outcome: 'pending_confirmation' })).status, 204);
  await f.restart();
  assert.equal(success(await f.track(finish)).duplicate, true);
  denied(await f.track({ ...finish, text: '更换结束结果' }));
  assert.equal(success(await f.call('get_personal_proactive_status', { requestId })).status, 'pending_confirmation');
  assert.equal((await f.proactive('claim')).status, 204);
  const closed = success(await f.track({ action: 'status', watchId }));
  assert.equal(closed.state, 'completed');
  assert.equal(closed.delivery, 'pending_confirmation');
  await f.waitForIdle();
  assert.equal(f.ordinary.deliveries.length, 1);
  assert.equal(f.due.deliveries.length, 2);
});

test('strict empty receipts consume only the original reply and keep the bound turn alive across restart', testOptions, async t => {
  const f = await taskResumeFixture(t);
  await f.subscribe(f.due);
  const job = await follow(f, 0);
  const { watchId, turnId } = job;
  const diagnostics = [];
  let sends = 0;
  const adapter = f.replyAdapter(async () => {
    sends++;
    if (sends === 2) {
      f.holdCallback();
      await f.accept('另一条仍在回调中的合成消息');
    }
    return sends === 4 ? { errmsg: '' } : {};
  }, row => diagnostics.push(row));
  for (let i = 1; i <= 4; i++) {
    const source = await f.accept('合成问题', undefined, adapter);
    await acknowledge(f, source);
    success(await f.call('queue_personal_reply', { eventId: source.eventId, text: '合成回答' }));
    const result = await adapter.replyOnce();
    assert.deepEqual(result, { outcome: 'unknown', reported: true, isolated: true });
    if (i === 2) {
      f.releaseCallback();
      await f.waitForIdle();
    }
    assert.equal(await f.replyState(source.eventId), 'unknown');
    assert.equal((await adapter.replyOnce()).outcome, 'idle');
    assert.equal(sends, i);
    assert.equal((await f.controls()).mode, 'auto');
    const current = success(await f.track({ action: 'status', watchId }));
    assert.equal(current.state, 'active');
    assert.equal(current.turnId, turnId);
    const trace = createHash('sha256').update('dotbridge:personal-receipt:v1\n' + source.eventId).digest('hex').slice(0, 16);
    const stages = diagnostics.filter(row => row.trace === trace);
    assert.deepEqual(stages.map(row => row.stage), ['reply_provider', 'reply_report']);
    assert.equal(stages[0].receiptKind, i === 4 ? 'empty_errmsg' : 'empty_object');
    assert.ok(stages.every(row => Number.isSafeInteger(row.at)));
    assert.doesNotMatch(JSON.stringify(stages), /fixture-|合成|[a-f0-9]{8}-[a-f0-9]{4}/u);
  }
  await f.restart();
  assert.equal((await f.controls()).repliesEnabled, true);
  await f.dueNow(watchId);
  const wake = await f.nextWake(0);
  const resumed = success(await f.track({ action: 'claim', ...wake.data }));
  assert.equal(resumed.turnId, turnId);
  const result = { action: 'finish', ...job, status: 'completed', text: '合成任务已完成。' };
  assert.equal(success(await f.track(result)).state, 'completed');
  assert.equal(success(await f.track(result)).duplicate, true);
  const report = await f.proactive('claim');
  assert.equal((await report.json()).requestId, 'wxjob.' + watchId + '.final');
  assert.equal((await f.proactive('claim')).status, 204);
});

test('stopping the due subscription invalidates the watch and leaves ordinary replies available', testOptions, async t => {
  const f = await taskResumeFixture(t);
  await f.subscribe(f.due);
  const { watchId, turnId } = await follow(f, 0);
  await f.dueNow(watchId);
  const wake = await f.nextWake(0);
  await f.waitForIdle();
  assert.deepEqual((await f.unsubscribe(f.due)).result, {});
  denied(await f.track({ action: 'claim', ...wake.data }));
  denied(await f.track({ action: 'finish', watchId, turnId, status: 'completed', text: '过期' }));
  assert.equal((await f.proactive('claim')).status, 204);
  assert.equal((await f.controls()).mode, 'auto');
  const plain = await f.accept('普通问题');
  await acknowledge(f, plain);
  const response = success(await f.call('queue_personal_reply', { eventId: plain.eventId, text: '可以回答。' }));
  assert.equal(response.outcome, 'reply_queued');
  assert.equal(f.ordinary.deliveries.length, 2);
  assert.equal(f.due.deliveries.length, 1);
});

test('a different grant or a changed binding cannot resume a private job', testOptions, async t => {
  const f = await taskResumeFixture(t);
  await f.subscribe(f.due);
  const { watchId, turnId } = await follow(f, 0);
  const foreign = await f.otherAccess();
  denied(await f.track({ action: 'status', watchId }, foreign));
  const finish = { action: 'finish', watchId, turnId, status: 'completed', text: '合成终态' };
  denied(await f.track(finish, foreign));
  assert.equal(success(await f.track({ action: 'status', watchId })).state, 'active');
  f.changeBinding();
  denied(await f.track(finish));
  await f.dueNow(watchId);
  await f.waitForIdle();
  assert.equal(f.due.deliveries.length, 0);
  assert.equal((await f.proactive('claim')).status, 204);
});

test('revocation before the next due time suppresses the wake after restart', testOptions, async t => {
  const f = await taskResumeFixture(t);
  await f.subscribe(f.due);
  const { watchId } = await follow(f, 0);
  assert.equal((await f.revoke()).status, 200);
  await f.restart();
  await f.dueNow(watchId);
  await f.waitForIdle();
  assert.equal(f.due.deliveries.length, 0);
  assert.equal(f.ordinary.deliveries.length, 1);
  assert.equal((await f.proactive('claim')).status, 204);
});

test('a signed follow-up identifies active jobs and adjusts only its intended watch', testOptions, async t => {
  const f = await taskResumeFixture(t);
  await f.subscribe(f.due);
  const original = await request(f, 0);
  await acknowledge(f, original);
  const { watchId } = success(await f.track(original));
  const turnId = randomUUID();
  success(await f.track({ action: 'bind', watchId, turnId }));
  const other = await follow(f, 0);
  const started = { action: 'progress', watchId, turnId, phase: 'started', text: '合成项目开始处理。' };
  denied(await f.track({ ...started, turnId: other.turnId }));
  const notice = success(await f.track(started));
  assert.equal(notice.delivery, 'queued');
  denied(await f.track(started));
  denied(await f.track({ ...started, phase: 'progress' }));
  const first = await f.proactive('claim');
  assert.equal(first.status, 200);
  const { requestId, claimToken } = await first.json();
  assert.equal(requestId, notice.requestId);
  assert.equal((await f.proactive('check', { requestId, claimToken })).status, 204);
  assert.equal((await f.proactive('result', { requestId, claimToken, outcome: 'submitted' })).status, 204);
  assert.equal((await f.proactive('claim')).status, 204);

  await f.restart();
  const change = await f.accept('这个项目每十分钟发一次进度');
  const list = { action: 'list', ...change };
  denied(await f.track(list));
  await acknowledge(f, change);
  denied(await f.track({ ...list, outerDigest: '1'.repeat(64) }));
  const visible = success(await f.track(list)).watches;
  assert.deepEqual(visible.map(item => item.watchId).sort(), [watchId, other.watchId].sort());
  const schedule = { action: 'schedule', watchId, ...change, reportEveryMinutes: 10 };
  denied(await f.track({ ...schedule, eventId: original.eventId, outerDigest: original.outerDigest }));
  const quoted = await f.accept('按上面说的', { svr_id: 'unknown-reference' });
  await acknowledge(f, quoted);
  assert.equal(success(await f.track({ action: 'list', ...quoted })).watches.length, 2);
  denied(await f.track({ ...schedule, ...quoted }));
  assert.equal(success(await f.track(schedule)).reportEveryMinutes, 10);
  assert.equal(success(await f.track(schedule)).reportEveryMinutes, 10);
  denied(await f.track({ ...schedule, watchId: other.watchId }));
  denied(await f.track({ ...schedule, reportEveryMinutes: 5 }));
  assert.equal(success(await f.track({ action: 'status', watchId: other.watchId })).reportEveryMinutes, 0);
  denied(await f.track({ ...started, phase: 'progress' }));
  await f.reportNow(watchId);
  const progress = { ...started, phase: 'progress', text: '合成任务还在运行。' };
  const receipt = success(await f.track(progress));
  assert.equal(receipt.delivery, 'queued');
  assert.notEqual(receipt.requestId, notice.requestId);
  denied(await f.track(progress));
  const queued = await f.proactive('claim');
  assert.equal(queued.status, 200);
  assert.equal((await queued.json()).requestId, receipt.requestId);
  assert.equal((await f.proactive('claim')).status, 204);
  const interruption = { action: 'finish', watchId, turnId, status: 'interrupted', text: '已中断。' };
  assert.equal(success(await f.track(interruption)).state, 'interrupted');
  denied(await f.track({ ...interruption, status: 'completed' }));
  assert.equal(success(await f.track(interruption)).duplicate, true);
  assert.equal((await f.proactive('claim')).status, 200);
  assert.equal((await f.proactive('claim')).status, 204);
});

test('a receipt before callback completion permits no mutation until the same event is accepted', testOptions, async t => {
  const f = await taskResumeFixture(t);
  await f.subscribe(f.due);
  const { watchId } = await follow(f, 0);
  f.holdCallback();
  const open = await request(f);
  const source = { eventId: open.eventId, outerDigest: open.outerDigest };
  const list = { action: 'list', ...source };
  const schedule = { action: 'schedule', watchId, ...source, reportEveryMinutes: 10 };
  const message = reply => reply.result?.content?.[0]?.text ?? '';
  assert.doesNotMatch(message(await f.track(open)), /callback_pending/);
  await acknowledge(f, open);
  for (const action of [open, list, schedule]) {
    const result = await f.track(action);
    denied(result);
    assert.match(message(result), /^callback_pending:/);
    assert.doesNotMatch(message(await f.track({ ...action, outerDigest: '0'.repeat(64) })), /callback_pending/);
  }
  assert.equal(success(await f.track({ action: 'status', watchId })).reportEveryMinutes, 0);
  f.releaseCallback();
  await f.waitForIdle();
  assert.equal(success(await f.track(list)).watches.length, 1);
  assert.equal(success(await f.track(open)).created, true);
  assert.equal(success(await f.track(open)).created, false);
  assert.equal(f.ordinary.deliveries.length, 2);
});

async function askProject(f, adapter) {
  const source = await f.accept('请查一下合成项目的原会话', undefined, adapter);
  await acknowledge(f, source);
  const ask = { ...source, action: 'ask', projectId: randomUUID(), threadId: randomUUID(), reportEveryMinutes: 0,
    scopeDigest: createHash('sha256').update(randomUUID()).digest('hex'), text: '要查合成项目的原会话进度吗？' };
  return { ask, ...success(await f.track(ask)) };
}

test('unknown question delivery frees the slot and old decisions cannot act on its replacement', testOptions, async t => {
  const f = await taskResumeFixture(t);
  await f.subscribe(f.due);
  const active = await follow(f, 10);
  let sends = 0;
  const adapter = f.replyAdapter(async () => { sends++; return {}; });
  const first = await askProject(f, adapter);
  assert.deepEqual(await adapter.replyOnce(), { outcome: 'unknown', reported: true, isolated: true });
  const stale = await f.accept('确认');
  await acknowledge(f, stale);
  denied(await f.track({ action: 'confirm', ...stale, watchId: first.watchId, scopeDigest: first.ask.scopeDigest }));
  const second = await askProject(f);
  assert.equal(second.state, 'awaiting_confirmation');
  assert.ok(second.questionNumber > first.questionNumber);
  assert.equal(await f.replyState(first.ask.eventId), 'unknown');
  assert.equal(success(await f.track({ action: 'status', watchId: first.watchId })).state, 'question_unknown');
  await f.submitQuestion(second.ask.eventId);
  await f.restart();
  const retry = success(await f.track(first.ask));
  assert.equal(retry.state, 'question_unknown');
  assert.equal(retry.questionNumber, first.questionNumber);
  assert.equal(retry.created, false);
  assert.equal(await f.replyState(first.ask.eventId), 'unknown');
  assert.equal((await adapter.replyOnce()).outcome, 'idle');
  assert.equal(sends, 1);
  const selected = { watchId: second.watchId, scopeDigest: second.ask.scopeDigest };
  const exact = '确认 ' + second.questionNumber;
  for (const [text, reference] of [
    ['确认'], ['取消确认'], ['确认 ' + first.questionNumber], ['取消确认 ' + first.questionNumber],
    ['确认 ' + (second.questionNumber + 1)], ['确认 0' + second.questionNumber], [exact + ' '],
    ['@dot ' + exact], [exact, { svr_id: 'no-such-source' }], ['确认 999999999999999999999'],
  ]) {
    const source = await f.accept(text, reference);
    denied(await f.call('record_personal_receipt', { eventId: source.eventId, acknowledgeTask: true }));
    await acknowledge(f, source);
    denied(await f.track({ ...second.ask, ...source }));
    denied(await f.track({ action: 'open', ...source, projectId: randomUUID(), threadId: randomUUID(), reportEveryMinutes: 0 }));
    denied(await f.track({ action: 'schedule', ...source, watchId: active.watchId, reportEveryMinutes: 0 }));
    for (const action of ['confirm', 'cancel']) denied(await f.track({ action, ...source, ...selected }));
    const list = { action: 'list', ...source };
    assert.deepEqual(success(await f.track(list)), { unmatchedDecision: true, replyState: 'queued' });
    assert.equal(await f.submitQuestion(source.eventId), '这条回复未触发操作，请核对最新编号或重新发送完整指令。');
    assert.deepEqual(success(await f.track(list)), { unmatchedDecision: true, replyState: 'submitted' });
  }
  assert.equal(success(await f.track({ action: 'status', watchId: second.watchId })).state, 'awaiting_confirmation');
  assert.equal(success(await f.track({ action: 'status', watchId: active.watchId })).reportEveryMinutes, 10);
  const ordinary = await f.accept('确认 合成项目当前有哪些在办任务？');
  await acknowledge(f, ordinary);
  assert.equal(success(await f.track({ action: 'list', ...ordinary })).watches[0].watchId, active.watchId);
  assert.equal(await f.replyState(ordinary.eventId), 'none');
  const source = await f.accept(exact);
  await acknowledge(f, source);
  const confirm = { action: 'confirm', ...source, ...selected };
  assert.equal(success(await f.track(confirm)).created, true);
  const repeat = await f.accept(exact);
  await acknowledge(f, repeat);
  denied(await f.track({ ...confirm, ...repeat }));
  assert.equal(success(await f.track({ action: 'list', ...repeat })).unmatchedDecision, true);
  assert.equal(success(await f.track(confirm)).created, false);
});

test('verified unknown question outcomes preserve unrelated tasks and respect the reply circuit', testOptions, async t => {
  const f = await taskResumeFixture(t);
  await f.subscribe(f.due);
  const job = await follow(f, 0);
  const outcomes = ['empty_errmsg', 'timeout', 'network_error', 'metadata'];
  for (const outcome of outcomes) {
    const adapter = f.replyAdapter(async () => {
      if (outcome === 'empty_errmsg') return { errmsg: '' };
      if (outcome === 'metadata') return { transport: 'fixture' };
      throw new IlinkSendError(outcome);
    });
    const pending = await askProject(f, adapter);
    const result = await adapter.replyOnce();
    const tripped = outcome === 'metadata';
    assert.deepEqual(result, { outcome: 'unknown', reported: true, [tripped ? 'circuitOpen' : 'isolated']: true });
    assert.equal(await f.replyState(pending.ask.eventId), 'unknown');
    assert.equal((await f.controls()).mode, tripped ? 'off' : 'auto');
    if (!tripped) {
      assert.equal(success(await f.track({ action: 'status', watchId: pending.watchId })).state, 'question_unknown');
      const active = success(await f.track({ action: 'status', watchId: job.watchId }));
      assert.equal(active.state, 'active');
      assert.equal(active.turnId, job.turnId);
    }
  }
});

test('a pairing change cannot release an uncertain question or authorize a numbered decision', testOptions, async t => {
  const f = await taskResumeFixture(t);
  await f.subscribe(f.due);
  const adapter = f.replyAdapter(async () => { f.changeBinding(); throw new IlinkSendError('timeout'); });
  const pending = await askProject(f, adapter);
  assert.deepEqual(await adapter.replyOnce(), { outcome: 'unknown', reported: false });
  denied(await f.track({ action: 'status', watchId: pending.watchId }));
  const source = await f.accept('确认 ' + pending.questionNumber);
  await acknowledge(f, source);
  denied(await f.track({ action: 'list', ...source }));
  denied(await f.track({ action: 'confirm', ...source, watchId: pending.watchId, scopeDigest: pending.ask.scopeDigest }));
});

test('a fresh unquoted numbered chat confirmation activates only the same pending delegation once', testOptions, async t => {
  const f = await taskResumeFixture(t);
  await f.subscribe(f.due);
  const old = await f.accept('确认 1');
  await acknowledge(f, old);
  const open = await request(f);
  await acknowledge(f, open);
  const scopeDigest = createHash('sha256').update(JSON.stringify([open.projectId, open.threadId, 'read'])).digest('hex');
  const ask = { ...open, action: 'ask', scopeDigest, text: '确认读取这个合成项目的原会话进度吗？' };
  denied(await f.track({ ...ask, text: '\\'.repeat(3200) }));
  denied(await f.track({ ...ask, text: '\\'.repeat(3190) }));
  assert.equal(await f.replyState(open.eventId), 'none');
  const pending = success(await f.track(ask));
  const { watchId, questionNumber } = pending;
  assert.ok(Number.isSafeInteger(questionNumber) && questionNumber > 0);
  assert.equal(pending.state, 'awaiting_confirmation');
  assert.equal(pending.created, false);
  assert.equal(pending.replyState, 'queued');
  assert.equal(success(await f.track(open)).created, false);
  assert.deepEqual(success(await f.track(ask)), pending);
  denied(await f.track({ ...ask, threadId: randomUUID() }));
  denied(await f.track({ ...ask, scopeDigest: '0'.repeat(64) }));
  denied(await f.track({ action: 'bind', watchId, turnId: randomUUID() }));
  const confirm = { action: 'confirm', watchId, scopeDigest };
  denied(await f.track({ ...confirm, ...old }));
  const early = await f.accept('确认 ' + questionNumber);
  await acknowledge(f, early);
  denied(await f.track({ ...confirm, ...early }));
  const deadline = new Date(pending.expiresAt + 8 * 3600_000).toISOString().slice(11, 19);
  assert.equal(await f.submitQuestion(open.eventId),
    ask.text + '\n请在北京时间 ' + deadline + ' 前直接回复“确认 ' + questionNumber + '”或“取消确认 ' + questionNumber + '”。');
  await f.restart();
  assert.equal(success(await f.track(ask)).questionNumber, questionNumber);
  const quote = await f.accept('确认 ' + questionNumber, { svr_id: 'invalid-quote' });
  await acknowledge(f, quote);
  denied(await f.track({ ...confirm, ...quote }));
  const choice = await f.accept('确认 ' + questionNumber);
  denied(await f.track({ ...confirm, ...choice }));
  await acknowledge(f, choice);
  const selection = success(await f.track({ action: 'list', ...choice })).confirmation;
  assert.equal(selection.watchId, watchId);
  assert.equal(selection.questionNumber, questionNumber);
  assert.equal(selection.eventId, open.eventId);
  assert.equal(selection.scopeDigest, scopeDigest);
  denied(await f.track({ ...confirm, ...choice, scopeDigest: '1'.repeat(64) }));
  denied(await f.track({ ...confirm, ...choice, outerDigest: '0'.repeat(64) }));
  denied(await f.track({ ...open, ...choice }));
  denied(await f.track({ ...confirm, ...choice }, await f.otherAccess()));
  const answers = await Promise.all([f.track({ ...confirm, ...choice }), f.track({ ...confirm, ...choice })]);
  const views = answers.map(success);
  assert.deepEqual(views.map(view => view.created).sort(), [false, true]);
  assert.ok(views.every(view => view.watchId === watchId && view.marker === pending.marker &&
    view.projectId === open.projectId && view.threadId === open.threadId && view.state === 'active'));
  await f.restart();
  assert.equal(success(await f.track({ ...confirm, ...choice })).created, false);
  assert.deepEqual(success(await f.track({ action: 'list', ...choice })), { decisionHandled: true });
  assert.equal(await f.replyState(choice.eventId), 'none');
  assert.equal((await f.proactive('claim')).status, 204);
});

test('only one question can be outstanding and a later cancellation prevents dispatch', testOptions, async t => {
  const f = await taskResumeFixture(t);
  await f.subscribe(f.due);
  const scopeDigest = 'a'.repeat(64);
  const open = await request(f);
  await acknowledge(f, open);
  const second = await request(f);
  await acknowledge(f, second);
  const questions = [open, second].map(args => ({ ...args, action: 'ask', text: '确认合成项目？', scopeDigest }));
  const submitted = await Promise.all(questions.map(args => f.track(args)));
  const accepted = submitted.findIndex(answer => answer.result?.structuredContent?.replyState === 'queued');
  assert.notEqual(accepted, -1);
  denied(submitted[1 - accepted]);
  const { watchId, questionNumber } = success(submitted[accepted]);
  await f.submitQuestion(questions[accepted].eventId);
  const choice = await f.accept('确认 ' + questionNumber);
  await acknowledge(f, choice);
  const cancel = await f.accept('取消确认 ' + questionNumber);
  await acknowledge(f, cancel);
  denied(await f.track({ action: 'confirm', watchId, scopeDigest, ...choice }));
  denied(await f.track({ action: 'confirm', watchId, scopeDigest, ...cancel }));
  const result = success(await f.track({ action: 'cancel', watchId, scopeDigest, ...cancel }));
  assert.equal(result.state, 'cancelled');
  assert.equal(result.created, false);
  const next = questions[1 - accepted];
  const { watchId: nextId, expiresAt, questionNumber: nextNumber } = success(await f.track(next));
  assert.ok(nextNumber > questionNumber);
  await f.submitQuestion(next.eventId);
  const later = await f.accept('确认 ' + nextNumber);
  await acknowledge(f, later);
  t.mock.method(Date, 'now', () => expiresAt + 1);
  denied(await f.track({ action: 'status', watchId: nextId }));
  denied(await f.track({ action: 'confirm', watchId: nextId, scopeDigest, ...later }));
  assert.equal(success(await f.track({ action: 'list', ...later })).unmatchedDecision, true);
  assert.equal(await f.submitQuestion(later.eventId), '这条回复未触发操作，请核对最新编号或重新发送完整指令。');
  await f.restart();
  const fresh = await request(f);
  await acknowledge(f, fresh);
  const newQuestion = success(await f.track({ ...fresh, action: 'ask', text: '核对合成项目？', scopeDigest }));
  assert.ok(newQuestion.questionNumber > nextNumber);
});

test('approval notices are unique per native item and keep the same turn active across wakes', testOptions, async t => {
  const f = await taskResumeFixture(t);
  await f.subscribe(f.due);
  const open = await request(f, 0);
  await acknowledge(f, open);
  success(await f.call('queue_personal_reply', { eventId: open.eventId, text: '已收到，正在核对。' }));
  const { watchId } = success(await f.track(open));
  const turnId = randomUUID();
  const approvalRef = createHash('sha256').update(randomUUID()).digest('hex');
  const notice = { action: 'progress', watchId, turnId, phase: 'awaiting_approval', approvalRef,
    text: '请在原会话确认合成项目的构建操作。' };
  denied(await f.track(notice));
  success(await f.track({ action: 'bind', watchId, turnId }));
  denied(await f.track({ ...notice, approvalRef: undefined }));
  denied(await f.track({ ...notice, approvalRef: 'invalid' }));
  denied(await f.track({ ...notice, phase: 'started' }));
  denied(await f.track({ ...notice, turnId: randomUUID() }));
  const reservedId = 'wxjob.' + watchId + '.approval.' + approvalRef;
  denied(await f.call('queue_personal_proactive', { requestId: reservedId, text: '另一条合成消息' }));
  const reports = await Promise.all([f.track(notice), f.track(notice)]);
  const [first, second] = reports.map(success);
  assert.equal(first.requestId, reservedId);
  assert.equal(first.requestId, second.requestId);
  assert.equal(reports.filter(reply => success(reply).duplicate).length, 1);
  assert.equal(first.lastReport, -1);
  assert.equal(first.nextReportAt, null);
  const queued = await f.proactive('claim');
  assert.equal(queued.status, 200);
  const { requestId, claimToken, text } = await queued.json();
  assert.equal(text, notice.text);
  assert.equal((await f.proactive('check', { requestId, claimToken })).status, 204);
  await f.restart();
  const repeat = success(await f.track({ ...notice, text: '请核对原会话的同一操作。' }));
  assert.equal(repeat.duplicate, true);
  assert.equal(repeat.delivery, 'pending_confirmation');
  assert.equal((await f.proactive('claim')).status, 204);
  await f.dueNow(watchId);
  const wake = await f.nextWake(0);
  const resumed = success(await f.track({ action: 'claim', ...wake.data }));
  assert.equal(resumed.turnId, turnId);
  assert.equal(resumed.state, 'active');
  const another = success(await f.track({ ...notice, approvalRef: 'a'.repeat(64) }));
  assert.notEqual(another.requestId, first.requestId);
  assert.equal((await f.proactive('claim')).status, 200);
  const final = { action: 'finish', watchId, turnId, status: 'completed', text: '合成任务已完成。' };
  assert.equal(success(await f.track(final)).state, 'completed');
  denied(await f.track(notice));
  assert.equal((await f.proactive('claim')).status, 200);
  assert.equal((await f.proactive('claim')).status, 204);
});

test('a wake can report a block before native dispatch and cannot restart a completed watch', testOptions, async t => {
  const f = await taskResumeFixture(t, { attachments: false });
  const stale = await request(f);
  await acknowledge(f, stale);
  await f.subscribe(f.due);
  denied(await f.track(stale));
  const original = await request(f, 0);
  await acknowledge(f, original);
  const { watchId, marker } = success(await f.track(original));
  await f.restart();
  await f.dueNow(watchId);
  const wake = await f.nextWake(0);
  const claim = success(await f.track({ action: 'claim', ...wake.data }));
  assert.equal(claim.turnId, null);
  assert.equal(claim.marker, marker);
  const stop = { action: 'finish', watchId, turnId: null, status: 'blocked', text: '任务尚未转交，请查验。' };
  assert.equal(success(await f.track(stop)).state, 'blocked');
  assert.equal(success(await f.track(original)).created, false);
  denied(await f.track({ action: 'bind', watchId, turnId: randomUUID() }));
  denied(await f.track({ action: 'claim', ...wake.data }));
  assert.equal((await f.proactive('claim')).status, 200);
  assert.equal((await f.proactive('claim')).status, 204);
});

test('an HTTP 410 task callback terminates only its own subscription', testOptions, async t => {
  const f = await taskResumeFixture(t);
  await f.subscribe(f.due);
  const { watchId } = await follow(f, 0);
  f.dueResponses.push(410);
  await f.dueNow(watchId);
  const wake = await f.nextWake(0);
  await f.waitForIdle();
  denied(await f.track({ action: 'claim', ...wake.data }));
  assert.equal((await f.controls()).mode, 'auto');
  const plain = await f.accept('普通消息仍可转发');
  await acknowledge(f, plain);
  assert.equal(f.ordinary.deliveries.length, 2);
  assert.equal(f.due.deliveries.length, 1);
});

test('one signed callback wakes two independent tasks, each with a single claim', testOptions, async t => {
  const f = await taskResumeFixture(t);
  await f.subscribe(f.due);
  const first = await follow(f, 0);
  const second = await follow(f, 10);
  await f.dueNow(first.watchId, second.watchId);
  const wake = await f.nextWake(0);
  const { wakeId, watchId, additionalWatchIds } = wake.data;
  assert.deepEqual([watchId, ...additionalWatchIds].sort(), [first.watchId, second.watchId].sort());
  for (const job of [first, second]) {
    const claim = { action: 'claim', watchId: job.watchId, wakeId };
    assert.equal(success(await f.track(claim)).turnId, job.turnId);
    denied(await f.track(claim));
    const finish = { action: 'finish', ...job, status: 'completed', text: '本项完成。' };
    assert.equal(success(await f.track(finish)).state, 'completed');
  }
  const requests = new Set();
  for (let index = 0; index < 2; index++) {
    const message = await f.proactive('claim');
    assert.equal(message.status, 200);
    requests.add((await message.json()).requestId);
  }
  assert.equal(requests.size, 2);
  assert.equal((await f.proactive('claim')).status, 204);
  await f.waitForIdle();
  assert.equal(f.ordinary.deliveries.length, 2);
  assert.equal(f.due.deliveries.length, 1);
});

async function queueReminders(f, job) {
  const started = success(await f.track({ ...job, action: 'progress', phase: 'started', text: '任务开始' }));
  const approval = success(await f.track({ ...job, action: 'progress', phase: 'awaiting_approval',
    approvalRef: 'b'.repeat(64), text: '请在原会话确认。' }));
  assert.equal(started.delivery, 'queued');
  assert.equal(approval.delivery, 'queued');
  return [started.requestId, approval.requestId];
}

async function takeNotices(f) {
  const ids = [];
  while (ids.length < 5) {
    const claim = await f.proactive('claim');
    if (claim.status === 204) return ids;
    assert.equal(claim.status, 200);
    const { requestId, claimToken } = await claim.json();
    assert.equal((await f.proactive('check', { requestId, claimToken })).status, 204);
    ids.push(requestId);
  }
  assert.fail('Unexpected number of notices');
}

test('completion replaces queued progress and approval notices with a single final message', testOptions, async t => {
  const f = await taskResumeFixture(t);
  await f.subscribe(f.due);
  const job = await follow(f, 10);
  const reminders = await queueReminders(f, job);
  const finish = { ...job, action: 'finish', text: '任务已完成。', status: 'completed' };
  const final = success(await f.track(finish));
  assert.equal(final.delivery, 'queued');
  assert.deepEqual(await takeNotices(f), [final.requestId]);
  for (const requestId of reminders) {
    assert.equal(success(await f.call('get_personal_proactive_status', { requestId })).status, 'cancelled');
  }
});

test('a committed finish suppresses queued reminders even while the outbox refuses the final notice', testOptions, async t => {
  const f = await taskResumeFixture(t);
  await f.subscribe(f.due);
  const job = await follow(f, 10);
  const other = await follow(f, 10);
  const reminders = await queueReminders(f, job);
  const otherIds = await queueReminders(f, other);
  const ordinary = { requestId: 'morning.report', text: '早报' };
  assert.equal(success(await f.call('queue_personal_proactive', ordinary)).status, 'queued');
  f.blockOutbox();
  const finish = { ...job, action: 'finish', text: '任务已结束。', status: 'completed' };
  assert.equal((await f.track(finish)).error?.code, -32603);
  assert.deepEqual(await f.pendingNotices(), ['wxjob.' + job.watchId + '.final']);
  assert.deepEqual((await takeNotices(f)).sort(), [...otherIds, ordinary.requestId].sort());
  for (const requestId of reminders) {
    assert.equal(success(await f.call('get_personal_proactive_status', { requestId })).status, 'cancelled');
  }
  await f.restartWithOutboxRestored();
  await f.waitForIdle();
  assert.deepEqual(await f.pendingNotices(), []);
  const duplicate = success(await f.track(finish));
  assert.equal(duplicate.duplicate, true);
  assert.deepEqual(await takeNotices(f), [duplicate.requestId]);
});

test('recovery after committing the final notice keeps its spent permit and an earlier claim', testOptions, async t => {
  const f = await taskResumeFixture(t);
  await f.subscribe(f.due);
  const job = await follow(f, 10);
  const reminders = await queueReminders(f, job);
  const { requestId, claimToken } = await (await f.proactive('claim')).json();
  assert.ok(reminders.includes(requestId));
  await f.blockNoticeRemoval();
  const finish = { ...job, action: 'finish', text: '完成', status: 'completed' };
  assert.equal((await f.track(finish)).error?.code, -32603);
  const finalId = 'wxjob.' + job.watchId + '.final';
  assert.deepEqual(await f.pendingNotices(), [finalId]);
  assert.deepEqual(await takeNotices(f), [finalId]);
  await f.restartWithRemovalRestored();
  await f.waitForIdle();
  assert.deepEqual(await f.pendingNotices(), []);
  assert.equal((await f.proactive('check', { requestId, claimToken })).status, 204);
  assert.equal((await f.proactive('result', { requestId, claimToken, outcome: 'submitted' })).status, 204);
  assert.equal(success(await f.track(finish)).duplicate, true);
  assert.equal(success(await f.track({ action: 'status', watchId: job.watchId })).delivery, 'pending_confirmation');
  assert.deepEqual(await takeNotices(f), []);
});

test('concurrent finish calls and claims can spend each task notice only once', testOptions, async t => {
  const f = await taskResumeFixture(t);
  await f.subscribe(f.due);
  const job = await follow(f, 10);
  const reminders = await queueReminders(f, job);
  const finish = { ...job, action: 'finish', text: '任务已完成。', status: 'completed' };
  const [first, claim, second] = await Promise.all([f.track(finish), f.proactive('claim'), f.track(finish)]);
  assert.equal([first, second].filter(reply => success(reply).duplicate).length, 1);
  const finalId = success(first).requestId;
  assert.ok([200, 204].includes(claim.status));
  const remaining = await takeNotices(f);
  if (claim.status === 200) {
    const { requestId, claimToken } = await claim.json();
    assert.ok(reminders.includes(requestId) || requestId === finalId);
    assert.equal((await f.proactive('check', { requestId, claimToken })).status, 204);
    assert.deepEqual(remaining, requestId === finalId ? [] : [finalId]);
  } else {
    assert.deepEqual(remaining, [finalId]);
  }
});

test('a restart between task and outbox commits recovers one terminal notice and no superseded progress', testOptions, async t => {
  const f = await taskResumeFixture(t);
  await f.subscribe(f.due);
  const job = await follow(f, 10);
  const prefix = 'wxjob.' + job.watchId;
  f.blockOutbox();
  const start = { ...job, action: 'progress', phase: 'started', text: '任务开始' };
  assert.equal((await f.track(start)).error?.code, -32603);
  assert.deepEqual(await f.pendingNotices(), [prefix + '.progress.0']);
  const finish = { ...job, action: 'finish', text: '执行已结束，结果未交付。', status: 'failed' };
  assert.equal((await f.track(finish)).error?.code, -32603);
  const status = { action: 'status', watchId: job.watchId };
  assert.equal(success(await f.track(status)).state, 'failed');
  assert.deepEqual(await f.pendingNotices(), [prefix + '.final']);
  assert.equal((await f.proactive('claim')).status, 204);
  await f.restartWithOutboxRestored();
  await f.waitForIdle();
  assert.deepEqual(await f.pendingNotices(), []);
  const message = await f.proactive('claim');
  assert.equal(message.status, 200);
  const { requestId, claimToken, text } = await message.json();
  assert.equal(requestId, prefix + '.final');
  assert.equal(text, finish.text);
  assert.equal((await f.proactive('check', { requestId, claimToken })).status, 204);
  assert.equal((await f.proactive('result', { requestId, claimToken, outcome: 'pending_confirmation' })).status, 204);
  await f.restart();
  assert.equal(success(await f.track(status)).delivery, 'pending_confirmation');
  assert.equal(success(await f.track(finish)).duplicate, true);
  assert.equal((await f.proactive('claim')).status, 204);
  assert.equal(f.due.deliveries.length, 0);
  assert.equal(f.ordinary.deliveries.length, 1);
});
