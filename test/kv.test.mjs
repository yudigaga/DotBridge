import assert from 'node:assert/strict';
import { mkdtempSync, readdirSync, rmdirSync, unlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { createOAuthKV, createRateLimit } from '../runtime/kv.mjs';

function fixture(t) {
  const directory = mkdtempSync(join(tmpdir(), 'dotbridge-sqlite-'));
  const open = new Set();
  t.after(() => {
    for (const store of open) store.close();
    for (const name of readdirSync(directory)) unlinkSync(join(directory, name));
    rmdirSync(directory);
  });
  return {
    path: join(directory, 'state.sqlite'),
    keep(store) { open.add(store); return store; },
    close(store) { store.close(); open.delete(store); },
  };
}

test('OAuth KV preserves grants, token expiration, and deletion across reopen', async (t) => {
  const f = fixture(t);
  t.mock.timers.enable({ apis: ['Date'], now: 1_800_000_000_000 });
  let kv = f.keep(createOAuthKV(f.path));
  await kv.put('grant:owner:a', JSON.stringify({ grant: 'synthetic' }), {
    expiration: 1_800_001_000, metadata: { clientId: 'synthetic-client' },
  });
  await kv.put('token:owner:a:one', 'synthetic-token', { expirationTtl: 60 });
  await kv.put('client:one', 'synthetic-client');
  await kv.delete('client:one');
  f.close(kv);

  kv = f.keep(createOAuthKV(f.path));
  assert.deepEqual(await kv.get('grant:owner:a', { type: 'json' }), { grant: 'synthetic' });
  assert.equal(await kv.get('token:owner:a:one'), 'synthetic-token');
  assert.equal(await kv.get('client:one'), null);
  assert.deepEqual((await kv.list({ prefix: 'grant:' })).keys, [
    { name: 'grant:owner:a', expiration: 1_800_001_000, metadata: { clientId: 'synthetic-client' } },
  ]);
  t.mock.timers.tick(60_000);
  assert.equal(await kv.get('token:owner:a:one'), null);
  assert.deepEqual((await kv.list({ prefix: 'token:' })).keys, []);
  t.mock.timers.tick(940_000);
  assert.equal(await kv.get('grant:owner:a'), null);
});

test('OAuth KV cursor stays valid when a revocation deletes the preceding page', async (t) => {
  const f = fixture(t);
  const kv = f.keep(createOAuthKV(f.path));
  for (const key of ['token:owner:a:1', 'token:owner:a:2', 'token:owner:a:3', 'token:owner:b:1']) {
    await kv.put(key, 'synthetic');
  }
  const prefix = 'token:owner:a:';
  const first = await kv.list({ prefix, limit: 2 });
  assert.equal(first.list_complete, false);
  assert.deepEqual(first.keys.map(({ name }) => name), ['token:owner:a:1', 'token:owner:a:2']);
  for (const { name } of first.keys) await kv.delete(name);
  const second = await kv.list({ prefix, cursor: first.cursor, limit: 2 });
  assert.equal(second.list_complete, true);
  assert.deepEqual(second.keys.map(({ name }) => name), ['token:owner:a:3']);
  await assert.rejects(kv.list({ prefix: 'token:owner:b:', cursor: first.cursor }), /cursor/);
});

test('rate limit remains enforced across connections and restart until window ends', async (t) => {
  const f = fixture(t);
  t.mock.timers.enable({ apis: ['Date'], now: 1_800_000_000_000 });
  const settings = { limit: 2, periodMs: 60_000 };
  const first = f.keep(createRateLimit(f.path, settings));
  const second = f.keep(createRateLimit(f.path, settings));
  const request = { key: '/oauth/token' };
  assert.deepEqual(await first.limit(request), { success: true });
  assert.deepEqual(await second.limit(request), { success: true });
  assert.deepEqual(await first.limit(request), { success: false });
  f.close(first);
  f.close(second);

  const restarted = f.keep(createRateLimit(f.path, settings));
  assert.deepEqual(await restarted.limit(request), { success: false });
  assert.deepEqual(await restarted.limit({ key: '/oauth/register' }), { success: true });
  t.mock.timers.tick(60_000);
  assert.deepEqual(await restarted.limit(request), { success: true });
});
