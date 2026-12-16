import assert from 'node:assert/strict';
import { createDecipheriv, createHash } from 'node:crypto';
import { channel } from 'node:diagnostics_channel';
import test from 'node:test';
import { createIlinkFileTransport } from '../offline/ilink/file-transport.mjs';

const supplier = 'https://ilinkai.weixin.qq.com';
const cdn = 'https://novac2c.cdn.weixin.qq.com';
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const result = (value = { ret: 0, message_id: '981' }) => Response.json(value);
const uploaded = () => new Response(null, { headers: { 'x-encrypted-param': 'fixture-uploaded' } });

function fixture({ bytes = Buffer.alloc(25_451, 0x35), upload = uploaded, native = () => result(), image = false,
  signal, stillAuthorized = () => true } = {}) {
  const parameters = [], posts = [], messages = [], logs = [];
  const transport = createIlinkFileTransport({ selectedOriginals: true, eventArtifacts: true, async request(url, options) {
    if (url.pathname === '/ilink/bot/getuploadurl') {
      assert.equal(url.origin, supplier);
      const item = JSON.parse(options.body);
      parameters.push(item);
      assert.equal(item.rawsize, bytes.length);
      assert.equal(item.filesize, (Math.floor(bytes.length / 16) + 1) * 16);
      return Response.json({ upload_full_url: `${cdn}/c2c/upload?encrypted_query_param=fixture-${parameters.length}&filekey=${item.filekey}` });
    }
    if (url.pathname === '/c2c/upload') {
      assert.equal(url.origin, cdn);
      posts.push(options);
      return upload(options, posts.length, parameters.at(-1));
    }
    assert.equal(url.origin + url.pathname, supplier + '/ilink/bot/sendmessage');
    messages.push(JSON.parse(options.body));
    return native(url, options, messages.length);
  } });
  const delivery = { bytes, name: image ? 'fixture.png' : 'fixture.apk', botToken: 'fixture-bot', contextToken: 'fixture-context',
    toUserId: 'fixture-owner', clientId: 'fixture-client-id', stillAuthorized, diagnostic: row => logs.push(row), signal };
  return { send: () => image ? transport.sendImage(delivery) : transport.sendFile(delivery), parameters, posts, messages, logs };
}

test('a 500 before EOF refreshes the permit and restarts AES from byte zero', async () => {
  const bytes = Buffer.alloc(8_670_739, 0x53);
  let initial;
  const f = fixture({ bytes, async upload({ body, headers, duplex }, attempt, parameters) {
    assert.equal(headers['Content-Length'], '8670752');
    assert.equal(duplex, 'half');
    if (attempt === 1) {
      const reader = body.getReader();
      initial = (await reader.read()).value;
      await reader.cancel();
      return new Response(null, { status: 500, headers: { 'x-error-message': 'request body read timeout' } });
    }
    const ciphertext = Buffer.from(await new Response(body).arrayBuffer());
    assert.equal(ciphertext.length, 8_670_752);
    assert.notDeepEqual(ciphertext.subarray(0, initial.length), initial);
    const decipher = createDecipheriv('aes-128-ecb', Buffer.from(parameters.aeskey, 'hex'), null);
    assert.equal(sha256(Buffer.concat([decipher.update(ciphertext), decipher.final()])), sha256(bytes));
    return uploaded();
  } });
  assert.deepEqual(await f.send(), { outcome: 'submitted' });
  assert.equal(f.parameters.length, 2);
  assert.notEqual(f.parameters[0].aeskey, f.parameters[1].aeskey);
  assert.notEqual(f.parameters[0].filekey, f.parameters[1].filekey);
  assert.ok(f.posts[0].signal.aborted);
  assert.ok(f.logs.some(row => row.httpStatus === 500 && row.cdnErrorMessage === 'request body read timeout'));
  assert.equal(f.messages.length, 1);
  assert.equal(f.messages[0].msg.client_id, 'fixture-client-id');
});

test('CDN stops after three attempts, on permanent 4xx, or on too-long Retry-After', async t => {
  await Promise.all([
    t.test('transient failures cap at three', async () => {
      const f = fixture({ upload: () => new Response(null, { status: 503 }) });
      assert.deepEqual(await f.send(), { outcome: 'rejected' });
      assert.equal(f.posts.length, 3);
      assert.equal(f.messages.length, 0);
    }),
    t.test('403 is permanent', async () => {
      const f = fixture({ upload: () => new Response(null, { status: 403 }) });
      assert.deepEqual(await f.send(), { outcome: 'rejected' });
      assert.equal(f.posts.length, 1);
    }),
    t.test('do not truncate the wait to the remaining budget', async () => {
      const f = fixture({ upload: () => new Response(null, { status: 429, headers: { 'Retry-After': '600' } }) });
      assert.deepEqual(await f.send(), { outcome: 'rejected' });
      assert.equal(f.posts.length, 1);
    }),
  ]);
});

test('CDN retries a reset but stops on unknown network failure or caller cancellation', async t => {
  await Promise.all([
    t.test('reset', async () => {
      const f = fixture({ upload(_options, attempt) {
        if (attempt === 1) throw new TypeError('fixture reset', { cause: { code: 'ECONNRESET' } });
        return uploaded();
      } });
      assert.deepEqual(await f.send(), { outcome: 'submitted' });
      assert.equal(f.posts.length, 2);
    }),
    t.test('unknown network failure', async () => {
      const f = fixture({ upload() { throw new TypeError('fixture unknown'); } });
      assert.deepEqual(await f.send(), { outcome: 'rejected' });
      assert.equal(f.posts.length, 1);
    }),
    t.test('caller cancellation stops retries', async () => {
      const controller = new AbortController();
      const f = fixture({ signal: controller.signal, upload() {
        controller.abort();
        return new Response(null, { status: 500 });
      } });
      assert.deepEqual(await f.send(), { outcome: 'rejected' });
      assert.equal(f.posts.length, 1);
      assert.equal(f.messages.length, 0);
    }),
  ]);
});

test('the CDN attempt timeout refreshes the slot while the owner operation is live', async t => {
  const originalTimeout = AbortSignal.timeout.bind(AbortSignal);
  const firstAttempt = new AbortController();
  let timers = 0;
  t.mock.method(AbortSignal, 'timeout', milliseconds => {
    // The first timer bounds the whole operation, the second is the first attempt.
    return ++timers === 2 ? firstAttempt.signal : originalTimeout(milliseconds);
  });
  const f = fixture({ upload(_options, attempt) {
    if (attempt === 1) firstAttempt.abort(new DOMException('fixture timeout', 'TimeoutError'));
    return uploaded();
  } });
  assert.deepEqual(await f.send(), { outcome: 'submitted' });
  assert.equal(f.posts.length, 2);
  assert.equal(f.messages.length, 1);
});

test('an early 200 without the media locator starts a fresh upload and never submits it', async () => {
  const f = fixture({ upload(_options, attempt) { return attempt === 1 ? new Response(null) : uploaded(); } });
  assert.deepEqual(await f.send(), { outcome: 'submitted' });
  assert.equal(f.posts.length, 2);
  assert.equal(f.messages.length, 1);
  assert.equal(f.messages[0].msg.item_list[0].file_item.media.encrypt_query_param, 'fixture-uploaded');
});

test('images preserve the previous single-attempt upload behavior', async () => {
  const bytes = Buffer.alloc(64);
  Buffer.from('89504e470d0a1a0a0000000d49484452', 'hex').copy(bytes);
  const f = fixture({ bytes, image: true, upload: () => new Response(null, { status: 500 }) });
  assert.deepEqual(await f.send(), { outcome: 'rejected' });
  assert.equal(f.posts.length, 1);
  assert.equal(f.messages.length, 0);
});

test('native preconnect retry keeps the identical message body', async () => {
  const f = fixture({ native(url, _options, attempt) {
    if (attempt === 1) {
      const request = { method: 'POST', path: url.pathname, origin: url.origin };
      channel('undici:request:create').publish({ request });
      throw new TypeError('fixture refusal', { cause: { code: 'ECONNREFUSED' } });
    }
    return result();
  } });
  assert.deepEqual(await f.send(), { outcome: 'submitted' });
  assert.equal(f.posts.length, 1);
  assert.equal(f.messages.length, 2);
  assert.deepEqual(f.messages[0], f.messages[1]);
});

test('native headers written, ambiguous 5xx, and contradictory rate-limit never repeat', async t => {
  await Promise.all([
    t.test('preconnect-looking error after dispatch', async () => {
      const f = fixture({ native(url) {
        const request = { method: 'POST', path: url.pathname, origin: url.origin };
        channel('undici:request:create').publish({ request });
        channel('undici:client:sendHeaders').publish({ request });
        throw new TypeError('fixture after dispatch', { cause: { code: 'ECONNREFUSED' } });
      } });
      assert.deepEqual(await f.send(), { outcome: 'unknown' });
      assert.equal(f.messages.length, 1);
    }),
    t.test('native HTTP 500 may have committed', async () => {
      const f = fixture({ native: () => new Response(null, { status: 500 }) });
      assert.deepEqual(await f.send(), { outcome: 'unknown' });
      assert.equal(f.messages.length, 1);
    }),
    t.test('non-accept evidence conflicts with success', async () => {
      const f = fixture({ native: () => result({ ret: -2, errmsg: 'rate limited', message_id: '981' }) });
      assert.deepEqual(await f.send(), { outcome: 'unknown' });
      assert.equal(f.messages.length, 1);
    }),
  ]);
});

test('a valid native 429 or exact rate-limit refusal waits before one second call', { concurrency: true }, async t => {
  await Promise.all([
    t.test('429 Retry-After', async () => {
      const f = fixture({ native(_url, _options, attempt) {
        return attempt === 1 ? new Response(null, { status: 429, headers: { 'Retry-After': '1' } }) : result();
      } });
      assert.deepEqual(await f.send(), { outcome: 'submitted' });
      assert.equal(f.posts.length, 1);
      assert.deepEqual(f.messages[0], f.messages[1]);
    }),
    t.test('explicit ret -2 and exact rate limited', async () => {
      const f = fixture({ native(_url, _options, attempt) {
        return attempt === 1 ? result({ ret: -2, errmsg: 'rate limited' }) : result();
      } });
      assert.deepEqual(await f.send(), { outcome: 'submitted' });
      assert.equal(f.posts.length, 1);
      assert.deepEqual(f.messages[0], f.messages[1]);
    }),
  ]);
});
