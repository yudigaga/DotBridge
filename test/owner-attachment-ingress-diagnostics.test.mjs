import assert from 'node:assert/strict';
import { createCipheriv, randomUUID } from 'node:crypto';
import { mkdtemp, realpath, rm, writeFile } from 'node:fs/promises';
import { registerHooks } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import test from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { openAttachmentGray } from '../offline/ilink/attachment-gray.mjs';
import { createOwnerIngressDiagnostic } from '../offline/ilink/peer-ingress-diagnostics.js';
import { ownerAttachmentBindingKey } from '../offline/ilink/personal-file-bridge.mjs';
import { createIlinkUpdateClient } from '../offline/ilink/update-client.js';
import { directImageFixture } from './attachment-fixtures.mjs';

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
const sample = 'private-fixture-text-981935';
const identity = { scannerId: 'fixture-owner', botId: 'fixture-bot', botToken: 'fixture-private-bot-token' };
const poll = { botToken: identity.botToken, cursor: 'fixture-private-cursor' };
const rows = values => values.map(([phase, outcome, count = 1]) => ({
  stage: 'owner_ingress_diagnostic', phase, outcome, count,
}));

test('diagnostics reject unknown values, cap counts and stop logging at the deadline', () => {
  let now = start;
  const observed = [];
  const emit = row => observed.push(row);
  const diagnostic = createOwnerIngressDiagnostic({ until: String(start + 60_000), now: () => now, emit });
  assert.equal(createOwnerIngressDiagnostic({ until: '', now: () => now, emit }), undefined);
  assert.equal(createOwnerIngressDiagnostic({ until: String(start + 600_001), now: () => now, emit }), undefined);
  for (let index = 0; index < 12; index++) diagnostic('poll', 'empty');
  diagnostic('poll', sample);
  diagnostic(sample, 'empty');
  now += 30_000;
  diagnostic('poll', 'empty');
  now += 30_000;
  diagnostic('poll', 'empty');
  assert.deepEqual(observed, rows([['poll', 'empty', 1], ['poll', 'empty', 2], ['poll', 'empty', 3],
    ['poll', 'empty', 4], ['poll', 'empty', 1]]));
});

test('synthetic poll replies report fixed outcomes without changing the result or retry errors', async () => {
  const scenarios = [
    { outcome: 'empty', response: () => Response.json({ ret: 0, msgs: [] }),
      value: { messages: [], cursor: poll.cursor } },
    { outcome: 'completed', response: () => Response.json({ ret: 0, msgs: [{ message_id: '1234', body: sample }],
      get_updates_buf: poll.cursor }), value: { messages: [{ message_id: '1234', body: sample }], cursor: poll.cursor } },
    { outcome: 'transport_rejected', response: () => new Response(sample, { status: 503 }), error: 'updates_unavailable' },
    { outcome: 'body_too_large', response: () => new Response('x'.repeat(256 * 1024 + 1)), error: 'updates_unavailable' },
    { outcome: 'json_invalid', response: () => new Response('{' + sample), error: 'updates_unavailable' },
    { outcome: 'response_invalid', response: () => Response.json({ ret: 7 }), error: 'updates_unavailable' },
    { outcome: 'batch_invalid', response: () => Response.json({ ret: 0, msgs: [{ message_id: sample }] }),
      error: 'updates_unavailable' },
    { outcome: 'account_cooldown', response: () => Response.json({ ret: -14 }), error: 'account_cooldown' },
  ];
  for (const { outcome, response, value, error } of scenarios) {
    const observed = [];
    const diagnostic = createOwnerIngressDiagnostic({ until: String(start + 10_000), now: () => start,
      emit: row => observed.push(row) });
    for (const enabled of [false, true]) {
      const client = createIlinkUpdateClient({ request: response, ...(enabled && { diagnostic }) });
      if (error) await assert.rejects(client.read(poll), { message: error });
      else assert.deepEqual(await client.read(poll), value);
    }
    assert.deepEqual(observed, rows([['poll', 'started'], ['poll', outcome]]));
  }
});

test('provider deadline remains an empty reply with the same cursor and has its own heartbeat', async () => {
  const observed = [];
  const diagnostic = createOwnerIngressDiagnostic({ until: String(start + 10_000), now: () => start,
    emit: row => observed.push(row) });
  const client = createIlinkUpdateClient({ timeoutMs: 2, diagnostic,
    async request(_url, { signal }) {
      await delay(12);
      throw signal.reason;
    } });
  assert.deepEqual(await client.read(poll), { messages: [], cursor: poll.cursor });
  assert.deepEqual(observed, rows([['poll', 'started'], ['poll', 'timed_out']]));
});

test('Peer observes only bound-owner shapes and emits redacted intake outcomes', async () => {
  const controller = new AbortController();
  const observed = [];
  let now = start;
  const diagnostic = createOwnerIngressDiagnostic({ until: String(start + 10_000), now: () => now,
    emit: row => observed.push(row) });
  const message = (id, item, extras) => ({ message_id: id, message_type: 1, message_state: 2,
    from_user_id: identity.scannerId, to_user_id: identity.botId, create_time_ms: start + 1,
    item_list: [item], ...extras });
  const photo = { type: 2, image_item: { media: { full_url: 'https://invalid.example/' + sample } } };
  const upload = { type: 4, file_item: { file_name: sample + '.xlsx', media: {} } };
  const plain = { type: 1, text_item: { text: sample } };
  let polls = 0;
  const cursors = [];
  const saved = [];
  const media = [];
  const result = await runPeerTrial({
    qrBinding: identity, personalDmConfirmed: true, expiresAt: start + 20_000, signal: controller.signal,
    now: () => now, ingressDiagnostic: diagnostic,
    readControls: async () => ({ mode: 'auto', repliesEnabled: true }),
    pauseWorker: async () => true,
    async readUpdates({ cursor }) {
      cursors.push(cursor);
      if (polls++ > 0) {
        controller.abort();
        return { messages: [], cursor };
      }
      now += 10;
      return { cursor: poll.cursor, messages: [
        message('100', photo, { from_user_id: 'unbound-' + sample }),
        message('101', photo, { group_id: sample }),
        message('102', upload, { create_time_ms: start }),
        message('103', photo),
        message('104', upload),
        message('105', plain),
        message('106', plain, { item_list: [plain, photo] }),
      ] };
    },
    pollState: { load: async () => ({ cursor: '', cooldownUntil: 0 }), save: async value => { saved.push(value); } },
    async receiveOwnerFile(item, { ingressDiagnostic }) {
      media.push(item.message_id);
      ingressDiagnostic('attachment', 'download_started');
      ingressDiagnostic('attachment', item.item_list[0].type === 2 ? 'download_metadata_invalid' : 'publish_accepted');
      ingressDiagnostic('attachment', sample);
    },
    workerRequest: () => assert.fail('unacknowledged synthetic text must not reach the worker'),
  });
  assert.deepEqual(result, { outcome: 'stopped', workerPaused: true });
  assert.deepEqual(media, ['103', '104']);
  assert.deepEqual(cursors, ['', poll.cursor]);
  assert.deepEqual(saved, [{ cursor: poll.cursor, cooldownUntil: 0 }]);
  assert.deepEqual(observed, rows([
    ['probe', 'ready'], ['owner', 'route_rejected'], ['shape', 'file'], ['owner', 'envelope_time_rejected'],
    ['shape', 'image'], ['attachment', 'download_started'], ['attachment', 'download_metadata_invalid'],
    ['shape', 'file', 2], ['attachment', 'download_started', 2], ['attachment', 'publish_accepted'],
    ['shape', 'text'], ['text', 'context_unavailable'], ['shape', 'multiple_items'],
  ]));
});

test('real owner attachment intake reports download, staging and publication without opening general diagnostics', async t => {
  const parent = await realpath(tmpdir());
  const directory = await mkdtemp(join(parent, 'dotbridge-ingress-diagnostic-'));
  const pairing = { ...identity, pairingId: randomUUID() };
  const subscriptionId = 'sub_' + 'a'.repeat(64);
  const bindingKey = ownerAttachmentBindingKey(pairing);
  await writeFile(join(directory, 'owner-files.json'), JSON.stringify({
    startsAt: start - 2000, subscriptionId, bindingKey,
  }), { mode: 0o600 });
  const gray = openAttachmentGray({ directory, loadBinding: () => pairing, now: () => start });
  t.after(async () => {
    gray?.close();
    assert.equal(dirname(await realpath(directory)), parent);
    await rm(directory, { recursive: true, force: true });
  });
  assert.ok(gray);
  const observed = [];
  const ordinaryDiagnostics = [];
  const published = [];
  const diagnostic = createOwnerIngressDiagnostic({ until: String(start + 10_000), now: () => start,
    emit: row => observed.push(row) });
  const key = Buffer.alloc(16, 1);
  const cipher = createCipheriv('aes-128-ecb', key, null);
  const ciphertext = Buffer.concat([cipher.update(directImageFixture().bytes), cipher.final()]);
  const intake = gray.createIntake({
    request: async () => new Response(ciphertext),
    publish: async data => { published.push(data); return true; },
    emit: row => ordinaryDiagnostics.push(row),
    pairingKey: bindingKey, classifyAttachment: true,
  });
  const receive = (id, media, ingressDiagnostic) => intake.receive({
    message_id: id, message_type: 1, from_user_id: pairing.scannerId, to_user_id: pairing.botId,
    create_time_ms: start - 1000, item_list: [{ type: 2, image_item: { media, mid_size: ciphertext.length } }],
  }, { startedAt: start - 2000, pairingId: pairing.pairingId, readActiveSubscription: () => subscriptionId, ingressDiagnostic });
  const media = { encrypt_query_param: sample, aes_key: Buffer.from(key.toString('hex')).toString('base64'), encrypt_type: 1 };
  assert.deepEqual(await receive('201', media), { outcome: 'published' });
  assert.deepEqual(observed, []);
  assert.deepEqual(await receive('202', media, diagnostic), { outcome: 'published' });
  assert.deepEqual(await receive('203', {}, diagnostic), { outcome: 'intake_unavailable' });
  assert.deepEqual(published.map(value => value.attachmentKind), ['image', 'image']);
  assert.deepEqual(ordinaryDiagnostics, []);
  assert.deepEqual(observed, rows([['attachment', 'download_started'], ['attachment', 'download_complete'],
    ['attachment', 'staged'], ['attachment', 'publish_accepted'], ['attachment', 'download_started', 2],
    ['attachment', 'download_key_invalid']]));
});
