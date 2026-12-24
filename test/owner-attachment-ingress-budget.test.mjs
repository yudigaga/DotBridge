import assert from 'node:assert/strict';
import { registerHooks } from 'node:module';
import test from 'node:test';
import { createOwnerIngressDiagnostic } from '../offline/ilink/peer-ingress-diagnostics.js';

const peer = new URL('../offline/ilink/peer-run.js', import.meta.url);
const hook = registerHooks({
  resolve(specifier, context, next) {
    return specifier === '../../../selected-file-ipc.mjs' && context.parentURL === peer.href
      ? next(new URL('../selected-file-ipc.mjs', import.meta.url).href, context) : next(specifier, context);
  },
});
let runPeerTrial;
try { ({ runPeerTrial } = await import(peer.href)); }
finally { hook.deregister(); }

const start = 1_800_000_000_000;
const privateValue = 'private-fixture-value';
const expected = values => values.map(([phase, outcome, count = 1]) => ({
  stage: 'owner_ingress_diagnostic', phase, outcome, count,
}));

test('budget mode stays dormant by default and does not share a deadline', () => {
  const emit = () => {};
  assert.equal(createOwnerIngressDiagnostic({ emit }), undefined);
  assert.equal(createOwnerIngressDiagnostic({ emit, mediaEvents: '0' }), undefined);
  assert.equal(createOwnerIngressDiagnostic({ emit, mediaEvents: '5' }), undefined);
  assert.equal(createOwnerIngressDiagnostic({ emit, mediaEvents: '3', until: String(start + 10_000) }), undefined);
  assert.equal(typeof createOwnerIngressDiagnostic({
    emit, mediaEvents: '3', now: () => assert.fail('media budget uses no clock deadline'),
  }).beginMedia, 'function');
});

test('idle polling cannot consume later media slots, and the last event can finish its observation', () => {
  const observed = [];
  const diagnostic = createOwnerIngressDiagnostic({ mediaEvents: '2', emit: row => observed.push(row),
    now: () => assert.fail('media budget uses no clock deadline') });
  diagnostic('probe', 'ready');
  diagnostic('probe', 'ready');
  for (let index = 0; index < 1_000; index++) {
    diagnostic('poll', 'started');
    diagnostic('poll', 'empty');
  }
  diagnostic('poll', 'timed_out');
  diagnostic('poll', privateValue);
  assert.equal(diagnostic.beginMedia('text'), undefined);
  assert.equal(diagnostic.beginMedia(privateValue), undefined);
  const first = diagnostic.beginMedia('image');
  first('shape', 'image');
  first('attachment', 'download_started');
  first('attachment', 'download_started');
  first('attachment', privateValue);
  const last = diagnostic.beginMedia('file');
  assert.equal(diagnostic.beginMedia('image'), undefined);
  diagnostic('poll', 'completed');
  last('shape', 'file');
  last('attachment', 'download_started');
  last('attachment', 'download_complete');
  last('attachment', 'staged');
  last('attachment', 'publish_accepted');
  assert.deepEqual(observed, expected([
    ['probe', 'ready'], ['poll', 'started'], ['poll', 'empty'],
    ['poll', 'started', 2], ['poll', 'empty', 2], ['poll', 'timed_out'],
    ['shape', 'image'], ['attachment', 'download_started'], ['shape', 'file'],
    ['attachment', 'download_started', 2], ['attachment', 'download_complete'],
    ['attachment', 'staged'], ['attachment', 'publish_accepted'],
  ]));
});

test('one owner observation cannot exceed its fixed log allowance', () => {
  const observed = [];
  const diagnostic = createOwnerIngressDiagnostic({ mediaEvents: '1', emit: row => observed.push(row) });
  const report = diagnostic.beginMedia('file');
  const outcomes = ['download_started', 'download_complete', 'source_rejected', 'unsupported_envelope',
    'declared_size_mismatch', 'file_name_mismatch', 'image_requires_file', 'image_slot_used', 'digest_mismatch',
    'duplicate', 'download_failed', 'download_metadata_invalid', 'download_key_invalid', 'publish_accepted'];
  for (const outcome of outcomes) report('attachment', outcome);
  assert.deepEqual(observed, expected(outcomes.slice(0, 12).map(outcome => ['attachment', outcome])));
});

test('the live receive loop applies the budget only after both owner and bot match', async () => {
  const controller = new AbortController();
  const observed = [];
  const handled = [];
  const cursors = [];
  const saved = [];
  let now = start;
  let iterations = 0;
  const identity = { scannerId: 'fixture-owner', botId: 'fixture-bot', botToken: 'fixture-private-bot-token' };
  const diagnostic = createOwnerIngressDiagnostic({ mediaEvents: '1', emit: row => observed.push(row) });
  const plain = { type: 1, text_item: { text: privateValue } };
  const image = { type: 2, image_item: { media: { full_url: 'https://invalid.example/' + privateValue } } };
  const document = { type: 4, file_item: { file_name: privateValue + '.xlsx', media: {} } };
  const message = (id, item, extras) => ({ message_id: id, message_type: 1, message_state: 2,
    from_user_id: identity.scannerId, to_user_id: identity.botId, create_time_ms: start + 1,
    item_list: [item], ...extras });
  const result = await runPeerTrial({
    qrBinding: identity, personalDmConfirmed: true, expiresAt: start + 20_000, signal: controller.signal,
    now: () => now, ingressDiagnostic: diagnostic,
    readControls: async () => ({ mode: 'auto', repliesEnabled: true }),
    pauseWorker: async () => true,
    async readUpdates({ cursor }) {
      cursors.push(cursor);
      if (iterations++ > 0) {
        controller.abort();
        return { messages: [], cursor };
      }
      now += 10;
      return { cursor: 'fixture-next-cursor', messages: [
        message('101', image, { from_user_id: privateValue }),
        message('102', image, { to_user_id: privateValue }),
        message('103', plain),
        message('104', image),
        message('105', document),
      ] };
    },
    pollState: { load: async () => ({ cursor: 'fixture-existing-cursor', cooldownUntil: 0 }),
      save: async value => { saved.push(value); } },
    async receiveOwnerFile(item, { ingressDiagnostic }) {
      handled.push(item.message_id);
      ingressDiagnostic?.('attachment', 'staged');
      ingressDiagnostic?.('attachment', 'publish_accepted');
    },
    workerRequest: () => assert.fail('fixture text without an authorized context must not reach the worker'),
  });
  assert.deepEqual(result, { outcome: 'stopped', workerPaused: true });
  assert.deepEqual(handled, ['104', '105']);
  assert.deepEqual(cursors, ['fixture-existing-cursor', 'fixture-next-cursor']);
  assert.deepEqual(saved, [{ cursor: 'fixture-next-cursor', cooldownUntil: 0 }]);
  assert.deepEqual(observed, expected([['probe', 'ready'], ['shape', 'image'],
    ['attachment', 'staged'], ['attachment', 'publish_accepted']]));
});
