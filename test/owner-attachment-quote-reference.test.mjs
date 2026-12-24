import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import test from 'node:test';

import { createIlinkAdapter } from '../offline/ilink/adapter.js';
import { ownerPeerBinding } from '../wechat/scope.js';

const binding = ownerPeerBinding({ accountId: 'fixture-bot', botId: 'fixture-bot', senderId: 'fixture-owner' });
const at = 1_800_000_000_000;
const sourceId = '9007199254740993';
const quotedId = '18446744073709551615';
const otherId = '451';
const rawSentinel = 'fixture-private-value';

function fixture({ staged = true, onDiagnostic } = {}) {
  const attachmentId = randomUUID();
  const linked = [];
  const lookups = [];
  const diagnostics = [];
  const adapter = createIlinkAdapter({
    now: () => at,
    verifyDirect: message => ({ kind: 'live', chatType: 'direct', ...binding, message }),
    credentialStore: { load: () => ({ binding, enrollmentSourceId: '321', botToken: 'synthetic-bot-token' }) },
    resolveAttachmentReference: async ({ binding: route, sourceId: quoted }) => {
      assert.deepEqual(route, binding);
      lookups.push(quoted);
      return staged && quoted === quotedId ? attachmentId : null;
    },
    workerRequest: async (path, envelope) => {
      assert.equal(path, '/personal/inbound');
      linked.push(envelope);
      return Response.json({ ok: true, id: randomUUID() }, { status: 202 });
    },
    attachmentReferenceDiagnostic(record) {
      diagnostics.push(record);
      onDiagnostic?.(record);
    },
  });
  function accept(ref, { sender = binding.senderId } = {}) {
    return adapter.acceptInbound({
      message_id: sourceId, message_type: 1, from_user_id: sender, to_user_id: binding.botId,
      create_time_ms: at, context_token: 'synthetic-context-token',
      item_list: [{ type: 1, text_item: { text: '请将文件交给原会话' }, ref_msg: ref }],
    });
  }
  return { accept, attachmentId, linked, lookups, diagnostics };
}

test('an exact native NONE placeholder resolves the staged file with either authentic ID field', async () => {
  const observed = {
    type: 0, msg_id: quotedId, create_time_ms: at - 1000, update_time_ms: at - 800, is_completed: true,
    button_item_list: [], at_bot_username_list: [],
  };
  for (const ref of [
    { message_item: { type: 0, msg_id: quotedId } },
    { svr_id: quotedId, message_item: { type: 0 } },
    { svr_id: quotedId, message_item: observed },
    { message_item: { ...observed, create_time_ms: String(observed.create_time_ms), is_completed: false } },
    { svr_id: quotedId },
    { svr_id: quotedId, message_item: { type: 4, msg_id: quotedId, file_item: { file_name: 'fixture.zip' } } },
  ]) {
    const f = fixture();
    assert.equal((await f.accept(ref)).ok, true);
    assert.deepEqual(f.lookups, [quotedId]);
    assert.equal(f.linked[0].attachmentReference, f.attachmentId);
    assert.deepEqual(f.linked[0].message.item_list[0].ref_msg, {});
    assert.deepEqual(f.diagnostics.map(record => record.outcome), ['linked']);
    assert.ok(!Object.hasOwn(f.diagnostics[0], 'shape'));
  }
});

test('NONE with conflicting or missing authentic ID, content, or unknown fields stays unlinked', async () => {
  const blocked = [
    [{ svr_id: quotedId, message_item: { type: 0, msg_id: otherId } }, 'conflicting_ids'],
    [{ svr_id: quotedId, message_id: otherId, message_item: { type: 0, msg_id: quotedId } }, 'conflicting_ids'],
    [{ message_item: { type: 0 } }, 'missing_id'],
    [{ message_id: quotedId, message_item: { type: 0 } }, 'unsupported_shape'],
    [{ msg_id: quotedId, message_item: { type: 0 } }, 'unsupported_shape'],
    [{ svr_id: quotedId, message_item: { type: 0, text_item: { text: rawSentinel } } }, 'unsupported_shape'],
    [{ svr_id: quotedId, message_item: { type: 0, image_item: { media: { fixture: rawSentinel } } } }, 'unsupported_shape'],
    [{ svr_id: quotedId, message_item: { type: 0, file_item: { file_name: rawSentinel } } }, 'unsupported_shape'],
    [{ svr_id: quotedId, message_item: { type: 0, unknown_item: { value: rawSentinel } } }, 'unsupported_shape'],
    [{ svr_id: quotedId, message_item: { type: 0, button_item_list: [{ value: rawSentinel }] } }, 'unsupported_shape'],
    [{ svr_id: quotedId, message_item: { type: 0, at_bot_username_list: [rawSentinel] } }, 'unsupported_shape'],
    [{ svr_id: quotedId, message_item: { type: 0, create_time_ms: { value: rawSentinel } } }, 'unsupported_shape'],
    [{ svr_id: quotedId, message_item: { type: 0 }, partial_text: { start: rawSentinel } }, 'unsupported_shape'],
  ];
  for (const [ref, outcome] of blocked) {
    const f = fixture();
    assert.equal((await f.accept(ref)).ok, true);
    assert.deepEqual(f.lookups, []);
    assert.ok(!Object.hasOwn(f.linked[0], 'attachmentReference'));
    assert.deepEqual(f.diagnostics.map(record => record.outcome), [outcome]);
    assert.equal(Object.hasOwn(f.diagnostics[0], 'shape'), outcome === 'unsupported_shape');
    assert.ok(!JSON.stringify(f.diagnostics).includes(rawSentinel));
    assert.ok(!JSON.stringify(f.diagnostics).includes(quotedId));
  }
});

test('NONE never links without the staged lookup or when the source is not the bound owner', async () => {
  const ref = { message_item: { type: 0, msg_id: quotedId } };
  const absent = fixture({ staged: false });
  assert.equal((await absent.accept(ref)).ok, true);
  assert.deepEqual(absent.lookups, [quotedId]);
  assert.ok(!Object.hasOwn(absent.linked[0], 'attachmentReference'));
  assert.deepEqual(absent.diagnostics, [{
    stage: 'attachment_reference', outcome: 'staged_miss', apiReferenceRejected: false,
  }]);
  const other = fixture();
  assert.deepEqual(await other.accept(ref, { sender: 'fixture-other-sender' }), { ok: false, code: 'source_rejected' });
  assert.deepEqual(other.lookups, []);
  assert.deepEqual(other.linked, []);
  assert.deepEqual(other.diagnostics, []);
});

test('unsupported shape diagnostics emit bounded labels only and leave the flag path unchanged', async () => {
  const f = fixture({ onDiagnostic() { throw new Error('synthetic diagnostic sink unavailable'); } });
  const ref = { svr_id: quotedId, partial_text: { start: rawSentinel },
    message_item: { type: 99, text_item: { text: rawSentinel }, file_item: { file_name: rawSentinel }, image_item: {} } };
  assert.equal((await f.accept(ref)).ok, true);
  assert.deepEqual(f.lookups, []);
  assert.deepEqual(f.diagnostics, [{
    stage: 'attachment_reference', outcome: 'unsupported_shape', apiReferenceRejected: false,
    shape: { reference: 'record', item: 'record', itemType: 'other_integer', partialText: true, textItem: true,
      media: ['image_item', 'file_item'] },
  }]);
  const scalar = fixture();
  assert.equal((await scalar.accept(rawSentinel)).ok, true);
  assert.deepEqual(scalar.diagnostics[0].shape,
    { reference: 'scalar', item: 'absent', itemType: 'absent', partialText: false, textItem: false, media: [] });
});
