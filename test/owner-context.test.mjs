import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { link, mkdtemp, readFile, readdir, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { openOwnerContext, ownerContextRecorder } from '../offline/ilink/owner-context.mjs';

const hour = 3_600_000;
const present = 1_796_000_000_000;
const raw = { accountId: 'fixture-bot', botId: 'fixture-bot', senderId: 'fixture-owner' };
const qr = { pairingId: randomUUID(), scannerId: raw.senderId, botId: raw.botId, botToken: 'fixture-bot-token' };
const direct = { binding: raw, chatType: 'direct', contextToken: 'fixture-context', observedAt: present - 1000 };

async function directory(t) {
  const root = await mkdtemp(join(tmpdir(), 'dotbridge-context-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  return root;
}

test('retains only the latest verified context, its time and a binding check', async (t) => {
  const root = await directory(t);
  const store = await openOwnerContext(root, qr, { now: () => present });
  assert.equal(await store.load(), null);
  assert.equal(await store.save(direct), true);
  assert.equal(await store.save({ ...direct, observedAt: direct.observedAt - 1, contextToken: 'fixture-older' }), false);
  const latest = { ...direct, observedAt: present, contextToken: 'fixture-newest' };
  assert.equal(await store.save(latest), true);
  assert.deepEqual(await (await openOwnerContext(root, qr, { now: () => present })).load(), latest);
  const [name] = await readdir(root);
  const subdir = join(root, name);
  const stored = await readdir(subdir);
  assert.equal(stored.length, 1);
  const file = join(subdir, stored[0]);
  const evidence = await readFile(file, 'utf8');
  assert.deepEqual(Object.keys(JSON.parse(evidence)).sort(), ['bindingKey', 'contextToken', 'observedAt']);
  for (const value of [direct.contextToken, qr.botToken, qr.pairingId, raw.botId, raw.senderId]) assert.ok(!evidence.includes(value));
  if (process.platform !== 'win32') {
    assert.equal((await stat(subdir)).mode & 0o777, 0o700);
    assert.equal((await stat(file)).mode & 0o777, 0o600);
  }
});

test('rejects other participants, extra message data, expired activity and changed QR bindings', async (t) => {
  const root = await directory(t);
  let current = present;
  const options = { now: () => current };
  const store = await openOwnerContext(root, qr, options);
  for (const sample of [
    { ...direct, chatType: 'group' }, { ...direct, contextToken: '' },
    { ...direct, binding: { ...raw, senderId: 'fixture-other-owner' } },
    { ...direct, binding: { ...raw, accountId: 'fixture-other-bot', botId: 'fixture-other-bot' } },
    { ...direct, messageId: '1234' }, { ...direct, text: 'fixture-body' },
    { ...direct, observedAt: present + 1 }, { ...direct, observedAt: present - 24 * hour - 1 },
  ]) assert.equal(await store.save(sample), false);
  assert.equal(await store.load(), null);
  assert.equal(await store.save({ ...direct, observedAt: present - 24 * hour }), true);
  assert.ok(await store.load());
  for (const changed of [{ ...qr, pairingId: randomUUID() }, { ...qr, botToken: 'fixture-rotated' },
    { ...qr, scannerId: 'fixture-new-owner' }]) {
    assert.equal(await (await openOwnerContext(root, changed, options)).load(), null);
  }
  current += 1;
  assert.equal(await store.load(), null);
});

test('a stalled or failed background write does not accumulate every accepted message', async () => {
  let finishFirst;
  let markFirst;
  let markNewest;
  const first = new Promise((resolve) => { markFirst = resolve; });
  const newest = new Promise((resolve) => { markNewest = resolve; });
  const seen = [];
  const recorder = ownerContextRecorder(async () => ({
    async save(value) {
      seen.push(value.observedAt);
      if (seen.length === 1) {
        markFirst();
        await new Promise((resolve) => { finishFirst = resolve; });
        throw new Error('fixture-cache-failure');
      }
      markNewest();
    },
  }));
  assert.equal(recorder({ ...direct, observedAt: 1 }), undefined);
  await first;
  for (const time of [2, 4, 3]) recorder({ ...direct, observedAt: time });
  finishFirst();
  await newest;
  assert.deepEqual(seen, [1, 4]);
});

test('rejects a cache state file linked outside the private directory', async (t) => {
  const root = await directory(t);
  const store = await openOwnerContext(root, qr, { now: () => present });
  assert.equal(await store.save(direct), true);
  await link(join(root, 'dotbridge-owner-context', 'latest.json'), join(root, 'fixture-hardlink'));
  await assert.rejects(() => store.load());
  await assert.rejects(() => store.save({ ...direct, observedAt: present }));
});
