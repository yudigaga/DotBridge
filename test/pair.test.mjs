import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { EventEmitter } from 'node:events';
import { mkdtemp, realpath, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { openCredentialStore, openQrCredentialStore } from '../offline/ilink/credential-store.js';
import { createIlinkQrClient } from '../offline/ilink/qr-client.js';
import { pair } from '../scripts/pair.mjs';
import { ownerPeerBinding } from '../wechat/scope.js';

const issued = { qrcode: 'private+qr&/handle', qrcode_img_content: 'fixture-private-display' };
const confirmed = { status: 'confirmed', ilink_user_id: 'synthetic-owner',
  ilink_bot_id: 'synthetic-bot', bot_token: 'fixture-opaque-token' };
const pin = '012345';
const origin = 'https://ilinkai.weixin.qq.com';

async function state(t) {
  const parent = await realpath(tmpdir());
  const folder = await mkdtemp(join(parent, 'dotbridge-pair-'));
  t.after(async () => {
    assert.equal(dirname(await realpath(folder)), parent);
    await rm(folder, { recursive: true });
  });
  return folder;
}

function screen(reply = 'YES') {
  const input = Object.assign(new EventEmitter(), {
    isTTY: true, isRaw: false,
    setRawMode(value) { this.isRaw = value; },
    pause() {},
  });
  const output = {
    isTTY: true, columns: 120, rows: 60, body: '',
    write(value) {
      this.body += value;
      if (value.includes('不回显')) {
        assert.equal(input.isRaw, true);
        const response = value.includes('验证码') ? pin : reply;
        queueMicrotask(() => input.emit('data', Buffer.from(response + '\r')));
      }
    },
  };
  return { input, output };
}

test('the real CLI accepts no provider overrides, stdin pipes or redirected output', async t => {
  const directory = await state(t);
  const script = fileURLToPath(new URL('../scripts/pair.mjs', import.meta.url));
  const config = join(directory, 'api.env');
  await writeFile(config, 'DOTBRIDGE_ILINK_STATE_PARENT=' + directory + '\n');
  for (const args of [[], ['--endpoint=https://not-a-provider.invalid']]) {
    const cli = spawnSync(process.execPath, ['--env-file=' + config, script, ...args],
      { cwd: directory, input: 'YES\n', encoding: 'utf8', env: { SystemRoot: process.env.SystemRoot }, timeout: 10_000 });
    assert.equal(cli.status, 1);
    assert.equal(cli.stdout, '');
    assert.match(cli.stderr, args.length ? /用法/u : /交互终端/u);
  }
  assert.equal(await (await openQrCredentialStore(directory)).load(), null);
});

test('first pairing accepts the owner confirmation, hides the PIN and is readable by the existing Peer', async t => {
  const directory = await state(t);
  const { input, output } = screen();
  const calls = [];
  const queue = [issued, { status: 'need_verifycode' }, confirmed];
  t.mock.method(globalThis, 'fetch', async (url, options) => {
    calls.push([new URL(url), options]);
    return Response.json(queue.shift());
  });
  assert.equal(await pair(directory, input, output), 'paired');
  assert.equal(input.isRaw, false);
  assert.equal(input.listenerCount('data'), 0);
  assert.equal(calls.length, 3);
  for (const [target, options] of calls) {
    assert.equal(target.origin, origin);
    assert.equal(options.redirect, 'manual');
    assert.equal(options.credentials, 'omit');
    assert.equal(options.headers['iLink-App-Id'], 'bot');
    assert.equal(options.headers.Authorization, undefined);
  }
  assert.equal(calls[0][0].pathname, '/ilink/bot/get_bot_qrcode');
  assert.equal(calls[0][0].search, '?bot_type=3');
  assert.equal(calls[0][1].method, 'POST');
  assert.deepEqual(JSON.parse(calls[0][1].body), { local_token_list: [] });
  for (const [url, options] of calls.slice(1)) {
    assert.equal(url.pathname, '/ilink/bot/get_qrcode_status');
    assert.equal(url.searchParams.get('qrcode'), issued.qrcode);
    assert.equal(options.method, 'GET');
  }
  assert.equal(calls[1][0].searchParams.has('verify_code'), false);
  assert.equal(calls[2][0].searchParams.get('verify_code'), pin);
  assert.match(output.body, /[▀▄█]/u);
  for (const value of [...Object.values(issued), ...Object.values(confirmed), pin]) {
    assert.equal(output.body.includes(value), false);
  }
  const saved = await (await openQrCredentialStore(directory)).load();
  assert.ok(ownerPeerBinding({ accountId: saved.botId, botId: saved.botId, senderId: saved.scannerId }));
  assert.equal(saved.botToken, confirmed.bot_token);
  assert.equal(saved.scannerId, confirmed.ilink_user_id);
  assert.equal(await pair(directory, input, output), 'already_paired');
  assert.equal(calls.length, 3);
  assert.deepEqual(await (await openQrCredentialStore(directory)).load(), saved);
});

test('unconfirmed, expired, redirected or cancelled sessions never publish credentials', async t => {
  const directory = await state(t);
  const store = await openQrCredentialStore(directory);
  let queue;
  t.mock.method(globalThis, 'fetch', async () => Response.json(queue.shift()));
  for (const [result, expected, reply] of [
    [{ status: 'expired' }, 'expired'],
    [{ status: 'scaned_but_redirect', redirect_host: 'other.invalid' }, 'scaned_but_redirect'],
    [{ status: 'binded_redirect' }, 'binded_redirect'],
    [{ status: 'verify_code_blocked' }, 'verify_code_blocked'],
    [{ ...confirmed, baseurl: 'https://other.invalid' }, 'unavailable'],
    [{ ...confirmed, ilink_bot_id: confirmed.ilink_user_id }, 'unavailable'],
    [{ ...confirmed, ret: -1 }, 'unavailable'],
    [{ ...confirmed, bot_token: '' }, 'unavailable'],
    [confirmed, 'cancelled', ''],
    [confirmed, 'cancelled', '\x03'],
  ]) {
    queue = [issued, result];
    const { input, output } = screen(reply);
    assert.equal(await pair(directory, input, output), expected);
    assert.equal(await store.load(), null);
    assert.equal(input.isRaw, false);
    assert.equal(output.body.includes(confirmed.bot_token), false);
  }
  queue = [issued, { status: 'confirmed_but_need_verifycode' }, { status: 'need_verifycode' }];
  const { input, output } = screen();
  assert.equal(await pair(directory, input, output), 'verification_failed');
  assert.equal(await store.load(), null);
});

test('a storage race and a legacy pairing both refuse to replace the existing owner', async t => {
  const directory = await state(t);
  const store = await openQrCredentialStore(directory);
  const record = { pairingId: randomUUID(), scannerId: 'prior-owner', botId: 'prior-bot', botToken: 'prior-token' };
  let requests = 0;
  t.mock.method(globalThis, 'fetch', async () => {
    if (++requests === 1) return Response.json(issued);
    assert.equal(await store.create(record), true);
    return Response.json(confirmed);
  });
  const { input, output } = screen();
  assert.equal(await pair(directory, input, output), 'already_paired');
  assert.deepEqual(await store.load(), record);
  const legacy = await state(t);
  await (await openCredentialStore(legacy)).create({
    binding: { accountId: 'a', botId: 'b', senderId: 's', conversationId: 'c' },
    botToken: 'legacy-token', enrollmentSourceId: 'legacy',
  });
  assert.equal(await pair(legacy, input, output), 'already_paired');
  assert.equal(requests, 2);
});

test('the QR client rejects oversize responses, redirect and transport failures without exposing provider details', async () => {
  for (const request of [
    async () => Response.redirect('https://other.invalid', 307),
    async () => Response.json({ ...issued, redirect_host: 'other.invalid' }),
    async () => Response.json({ ...issued, baseurl: 'https://other.invalid' }),
    async () => Response.json({ ...issued, bad: 'z'.repeat(33000) }),
    async () => Response.json({ ...issued, errcode: 1 }),
    async () => { throw new Error(confirmed.bot_token); },
  ]) {
    await assert.rejects(createIlinkQrClient({ request }).issue(), { message: 'qr_unavailable' });
  }
  const controller = new AbortController();
  controller.abort();
  let queried = false;
  const client = createIlinkQrClient({ request: async () => { queried = true; } });
  await assert.rejects(client.issue({ signal: controller.signal }), { message: 'qr_unavailable' });
  await assert.rejects(client.poll(issued.qrcode, { pin: '123\n' }), { message: 'qr_invalid_input' });
  assert.equal(queried, false);
});

test('a scan alone never saves a binding, cancellation aborts the outstanding status call', async t => {
  const directory = await state(t);
  const { input, output } = screen();
  let polls = 0;
  t.mock.method(globalThis, 'fetch', async (_, { method, signal }) => {
    if (method === 'POST') return Response.json(issued);
    if (++polls === 1) return Response.json({ status: 'scaned' });
    input.emit('data', Buffer.from('\x03'));
    assert.equal(signal.aborted, true);
    return Response.json(confirmed);
  });
  assert.equal(await pair(directory, input, output), 'cancelled');
  assert.equal(polls, 2);
  assert.equal(input.isRaw, false);
  assert.equal(await (await openQrCredentialStore(directory)).load(), null);
});
