import assert from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';
import { test } from 'node:test';
import { taskResumeFixture } from './fixtures/task-resume.mjs';

test('only direct canonical voice questions get one local summary without callbacks or delegation rights',
  { timeout: 45_000 }, async t => {
    const f = await taskResumeFixture(t);
    const sourceId = '18000000000000000100';
    async function ask(text, expected, options) {
      const response = await f.acceptVoice(text, options);
      assert.equal(response.status, 202);
      assert.equal(response.headers.get('X-DotBridge-Typing'), '1');
      const { id: eventId } = await response.json();
      assert.equal(await f.replyState(eventId), 'queued');
      assert.equal(await f.submitQuestion(eventId), expected);
      const outerDigest = createHash('sha256').update(eventId + '\n' + text).digest('hex');
      const result = await f.track({ action: 'open', eventId, outerDigest, reportEveryMinutes: 0,
        projectId: randomUUID(), threadId: randomUUID() });
      assert.ok(result.error || result.result?.isError === true);
    }
    await ask('任务进度', '在办任务数未知。', { sourceId });
    const duplicate = await f.acceptVoice('点桥状态', { sourceId });
    assert.equal(duplicate.status, 409);
    assert.equal((await duplicate.json()).code, 'duplicate');
    await f.subscribe(f.due);
    await ask('点桥状态', '来信订阅有效，任务检查订阅有效。当前在办 0 项。');
    await ask('任务进度', '当前在办 0 项。');
    await ask('请用文字提问', '语音可查点桥状态和任务进度。其他请求请用文字发送。');
    for (const [text, options] of [
      ['确认 1'], ['#示例项目 构建给我'], ['点桥状态', { extra: { ref_msg: {} } }],
      ['点桥状态', { extra: { text_item: { text: '任务进度' } } }], ['点桥状态', { fields: { from_user_id: 'other' } }],
      ['点桥状态', { fields: { group_id: 'group' } }], ['任务进度', { fields: { create_time_ms: Date.now() - 180_000 } }],
    ]) {
      const denied = await f.acceptVoice(text, options);
      assert.equal(denied.status, 409);
      assert.equal(denied.headers.has('X-DotBridge-Typing'), false);
    }
    await f.waitForIdle();
    assert.deepEqual(f.ordinary.deliveries, []);
    assert.deepEqual(f.due.deliveries, []);
  });
