import assert from 'node:assert/strict';
import { createCipheriv, createDecipheriv, createHash } from 'node:crypto';
import { test } from 'node:test';

import { createIlinkFileTransport, MAX_NATIVE_FILE_BYTES } from '../offline/ilink/file-transport.mjs';
import { directImageFixture } from './attachment-fixtures.mjs';

const api = 'https://ilinkai.weixin.qq.com/ilink/bot';
const cdn = 'https://novac2c.cdn.weixin.qq.com/c2c';
const token = 'synthetic-bot-token';
const key = Buffer.from('00112233445566778899aabbccddeeff', 'hex');
const pdf = Buffer.from('%PDF-1.4\nSynthetic attachment\n%%EOF\n');
const png = Buffer.from('89504e470d0a1a0a00000000', 'hex');
const jpeg = Buffer.from('ffd8ffe00000ffd9', 'hex');
const md5 = (bytes) => createHash('md5').update(bytes).digest('hex');
const encrypt = (bytes) => {
  const cipher = createCipheriv('aes-128-ecb', key, null);
  return Buffer.concat([cipher.update(bytes), cipher.final()]);
};
const attachment = (extra = {}, media = {}) => ({
  type: 4,
  file_item: {
    file_name: '示例.pdf',
    len: String(pdf.length),
    md5: md5(pdf),
    media: {
      encrypt_query_param: 'fixture-download+a=/',
      aes_key: Buffer.from(key.toString('hex'), 'ascii').toString('base64'),
      encrypt_type: 1,
      ...media,
    },
    ...extra,
  },
});
const outbound = (overrides = {}) => ({
  botToken: token,
  contextToken: 'synthetic-direct-context',
  toUserId: 'fixture-owner@im.wechat',
  name: '原件.pdf',
  bytes: pdf,
  clientId: 'fixture-file-send',
  ...overrides,
});

test('downloads the native encrypted file byte-for-byte without sending chat credentials to CDN', async () => {
  const native = attachment();
  let reads = 0;
  const transport = createIlinkFileTransport({
    request: async (url, request) => {
      reads++;
      assert.equal(url.origin + url.pathname, cdn + '/download');
      assert.equal(url.searchParams.get('encrypted_query_param'), 'fixture-download+a=/');
      assert.equal(request.method, 'GET');
      assert.equal(request.redirect, 'manual');
      assert.equal(new Headers(request.headers).get('Authorization'), null);
      return new Response(encrypt(pdf));
    },
  });
  assert.deepEqual(await transport.download(native), pdf);
  assert.equal(native.file_item.file_name, '示例.pdf');
  assert.equal(reads, 1);
});

test('an absent file declaration uses a trusted exact byte count without changing the message', async () => {
  const native = attachment();
  delete native.file_item.len;
  let requests = 0;
  const transport = createIlinkFileTransport({ request: async (url, init) => {
    requests++;
    assert.equal(url.origin + url.pathname, cdn + '/download');
    assert.equal(new Headers(init.headers).has('Authorization'), false);
    return new Response(encrypt(pdf));
  } });
  for (const expectedFileBytes of [undefined, 0, -1, 1.5, String(pdf.length), MAX_NATIVE_FILE_BYTES + 1]) {
    await assert.rejects(transport.download(native, { expectedFileBytes }));
  }
  for (const len of [undefined, null, pdf.length, '', `0${pdf.length}`, ` ${pdf.length}`]) {
    await assert.rejects(transport.download(attachment({ len }), { expectedFileBytes: pdf.length }));
  }
  assert.equal(requests, 0);
  assert.deepEqual(await transport.download(native, { expectedFileBytes: pdf.length }), pdf);
  assert.equal(Object.hasOwn(native.file_item, 'len'), false);
  assert.equal(requests, 1);
});

test('the trusted byte count still bounds ciphertext and checks decrypted length and MD5', async () => {
  const native = attachment();
  delete native.file_item.len;
  const ciphertext = encrypt(pdf);
  const wrongLength = encrypt(Buffer.concat([pdf, Buffer.from('x')]));
  assert.equal(wrongLength.length, ciphertext.length);
  const withoutMd5 = { ...native.file_item };
  delete withoutMd5.md5;
  for (const [message, body] of [
    [native, Buffer.concat([ciphertext, Buffer.alloc(1)])],
    [{ ...native, file_item: withoutMd5 }, wrongLength],
    [native, encrypt(Buffer.alloc(pdf.length, 1))],
  ]) {
    const transport = createIlinkFileTransport({ request: async () => new Response(body) });
    await assert.rejects(transport.download(message, { expectedFileBytes: pdf.length }),
      { message: /^attachment_(?:response_invalid|integrity_failed)$/u });
  }
});

test('downloads the bounded ciphertext of an encrypted native image, refusing an unverified plaintext fallback', async () => {
  const native = {
    type: 2,
    image_item: {
      aeskey: key.toString('hex'),
      mid_size: encrypt(png).length,
      media: { full_url: cdn + '/download?encrypted_query_param=picture' },
    },
  };
  let reads = 0;
  const transport = createIlinkFileTransport({ request: async () => {
    reads++;
    return new Response(encrypt(png));
  } });
  assert.deepEqual(await transport.download(native), png);
  await assert.rejects(transport.download({ ...native, image_item: { ...native.image_item, aeskey: undefined } }));
  await assert.rejects(transport.download({ ...native, image_item: { ...native.image_item, mid_size: undefined } }));
  assert.equal(reads, 1);
});

test('accepts an absent image ciphertext size only in the authorized encrypted path', async () => {
  const native = { type: 2, image_item: {
    aeskey: key.toString('hex'), media: { full_url: cdn + '/download?encrypted_query_param=picture' },
  } };
  let calls = 0;
  let body = encrypt(png);
  let headers;
  const capture = createIlinkFileTransport({ request: async (url, init) => {
    assert.equal(url.origin + url.pathname, cdn + '/download');
    assert.equal(new Headers(init.headers).has('Authorization'), false);
    calls++;
    return new Response(body, { headers });
  } });
  const direct = { allowMissingImageSize: true };
  await assert.rejects(capture.download(native));
  await assert.rejects(capture.download({ ...native, image_item: { ...native.image_item, aeskey: undefined } }, direct));
  for (const mid_size of [undefined, null, String(body.length), body.length + 1, MAX_NATIVE_FILE_BYTES + 32]) {
    await assert.rejects(capture.download({ ...native, image_item: { ...native.image_item, mid_size } }, direct));
  }
  assert.equal(calls, 0);
  assert.deepEqual(await capture.download(native, direct), png);
  await assert.rejects(capture.download({ ...native, image_item: { ...native.image_item, mid_size: body.length + 16 } }, direct));
  body = body.subarray(0, body.length - 1);
  await assert.rejects(capture.download(native, direct), { message: 'attachment_integrity_failed' });
  headers = { 'Content-Length': String(MAX_NATIVE_FILE_BYTES + 17) };
  await assert.rejects(capture.download(native, direct), { message: 'attachment_response_invalid' });
  assert.equal(calls, 4);
});

test('refuses unrelated origins, confusing CDN URL paths, quotes, and oversized metadata before I/O', async () => {
  let requests = 0;
  const transport = createIlinkFileTransport({ request: async () => { requests++; throw new Error('fixture error'); } });
  for (const full_url of [
    'https://unrelated.example.invalid/c2c/download?encrypted_query_param=fixture',
    cdn + '/wrong?encrypted_query_param=fixture',
    cdn + '/download?encrypted_query_param=fixture&encrypted_query_param=other',
    cdn + '/download?encrypted_query_param=fixture#fragment',
  ]) await assert.rejects(transport.download(attachment({}, { full_url })));
  await assert.rejects(transport.download(attachment({ len: String(MAX_NATIVE_FILE_BYTES + 1) })));
  await assert.rejects(transport.download({ ...attachment(), ref_msg: { title: 'fixture quote' } }));
  await assert.rejects(transport.download(attachment({ file_name: '../fixture.pdf' })));
  assert.equal(requests, 0);
});

test('rejects redirected, oversized, and corrupted CDN results without exposing provider details', async () => {
  const native = attachment();
  for (const response of [
    () => Response.redirect('https://unrelated.example.invalid/fixture'),
    () => new Response(Buffer.alloc(encrypt(pdf).length + 1)),
    () => new Response(encrypt(pdf), { headers: { 'Content-Length': '100' } }),
    () => new Response(encrypt(Buffer.alloc(pdf.length, 1))),
  ]) {
    let requests = 0;
    const transport = createIlinkFileTransport({ request: async () => { requests++; return response(); } });
    await assert.rejects(transport.download(native), { message: /^attachment_[a-z_]+$/u });
    assert.equal(requests, 1);
  }
});

for (const [name, bytes] of [['原件.pdf', pdf], ['原件.png', png], ['原件.jpg', jpeg]]) {
  test(`uploads ${name} as native FILE and preserves bytes, name, and direct context`, async () => {
    const original = outbound({ name, bytes });
    let requests = 0;
    let metadata;
    const transport = createIlinkFileTransport({
      request: async (url, request) => {
        requests++;
        assert.equal(request.method, 'POST');
        assert.equal(request.redirect, 'manual');
        const headers = new Headers(request.headers);
        if (requests === 1) {
          assert.equal(url.href, api + '/getuploadurl');
          assert.equal(headers.get('authorization'), 'Bearer ' + token);
          metadata = JSON.parse(request.body);
          assert.equal(metadata.media_type, 3);
          assert.equal(metadata.to_user_id, original.toUserId);
          assert.equal(metadata.rawsize, bytes.length);
          assert.equal(metadata.rawfilemd5, md5(bytes));
          assert.equal(metadata.no_need_thumb, true);
          if (name.endsWith('.png')) {
            return Response.json({ upload_full_url: cdn + '/upload?encrypted_query_param=fixture-upload' });
          }
          return Response.json({ ret: 0, upload_param: 'fixture-upload' });
        }
        if (requests === 2) {
          assert.equal(url.origin + url.pathname, cdn + '/upload');
          assert.equal(url.searchParams.get('encrypted_query_param'), 'fixture-upload');
          assert.equal(url.searchParams.get('filekey'), name.endsWith('.png') ? null : metadata.filekey);
          assert.equal(headers.get('authorization'), null);
          assert.equal(request.body.byteLength, metadata.filesize);
          const decipher = createDecipheriv('aes-128-ecb', Buffer.from(metadata.aeskey, 'hex'), null);
          assert.deepEqual(Buffer.concat([decipher.update(request.body), decipher.final()]), bytes);
          return new Response(null, { headers: { 'x-encrypted-param': 'fixture-download' } });
        }
        assert.equal(url.href, api + '/sendmessage');
        assert.equal(headers.get('authorization'), 'Bearer ' + token);
        const { msg } = JSON.parse(request.body);
        assert.equal(msg.context_token, original.contextToken);
        assert.equal(msg.to_user_id, original.toUserId);
        assert.equal(msg.client_id, original.clientId);
        assert.equal(msg.item_list.length, 1);
        const [file] = msg.item_list;
        assert.equal(file.type, 4);
        assert.equal(file.file_item.file_name, original.name);
        assert.equal(file.file_item.len, String(bytes.length));
        assert.equal(file.file_item.media.encrypt_query_param, 'fixture-download');
        assert.equal(Buffer.from(file.file_item.media.aes_key, 'base64').toString('ascii'), metadata.aeskey);
        return Response.json({ ret: 0 });
      },
    });
    assert.deepEqual(await transport.sendFile(original), { outcome: 'submitted' });
    assert.equal(requests, 3);
  });
}

test('rejects a provider-supplied third-party upload URL instead of retrying by another route', async () => {
  let requests = 0;
  const t = createIlinkFileTransport({ request: async () => {
    requests++;
    return Response.json({ upload_full_url: 'https://unrelated.example.invalid/fixture', upload_param: 'unused' });
  } });
  assert.deepEqual(await t.sendFile(outbound()), { outcome: 'rejected' });
  assert.equal(requests, 1);
});

test('the native send result is conservative and no cloud request is retried', async () => {
  for (const [answer, outcome] of [
    [() => { throw new Error('synthetic-sensitive-value'); }, 'unknown'],
    [() => Response.json({}), 'unknown'],
    [() => Response.json({ ret: -2 }), 'rejected'],
    [() => Response.json({ ret: 0, success: false }), 'unknown'],
  ]) {
    let requests = 0;
    const t = createIlinkFileTransport({ request: async () => {
      requests++;
      if (requests === 1) return Response.json({ upload_param: 'fixture-upload' });
      if (requests === 2) return new Response(null, { headers: { 'x-encrypted-param': 'fixture-download' } });
      return answer();
    } });
    assert.deepEqual(await t.sendFile(outbound()), { outcome });
    assert.equal(requests, 3);
  }
});

test('revocation during upload prevents submitting the native message', async () => {
  let authorized = true;
  const paths = [];
  const transport = createIlinkFileTransport({ request: async (url) => {
    paths.push(url.pathname);
    if (url.pathname.endsWith('/getuploadurl')) return Response.json({ upload_param: 'fixture-upload' });
    authorized = false;
    return new Response(null, { headers: { 'x-encrypted-param': 'fixture-download' } });
  } });
  assert.deepEqual(await transport.sendFile(outbound({ stillAuthorized: async () => authorized })), { outcome: 'rejected' });
  assert.deepEqual(paths, ['/ilink/bot/getuploadurl', '/c2c/upload']);
});

test('uploads the original PNG as a native IMAGE with the original reply context', async () => {
  const { bytes } = directImageFixture();
  const original = outbound({ name: undefined, bytes, stillAuthorized: async () => true });
  const calls = [];
  let metadata;
  let uploadBytes;
  let message;
  const transport = createIlinkFileTransport({ request: async (url, init) => {
    calls.push(url.origin + url.pathname);
    assert.equal(init.redirect, 'manual');
    if (url.pathname.endsWith('/getuploadurl')) {
      metadata = JSON.parse(init.body);
      return Response.json({ upload_param: 'fixture-upload' });
    }
    if (url.pathname.endsWith('/upload')) {
      assert.equal(new Headers(init.headers).get('authorization'), null);
      uploadBytes = init.body;
      return new Response(null, { headers: { 'x-encrypted-param': 'fixture-download' } });
    }
    message = JSON.parse(init.body).msg;
    return Response.json({ ret: 0 });
  } });
  assert.deepEqual(await transport.sendImage(original), { outcome: 'submitted' });
  assert.deepEqual(calls, [api + '/getuploadurl', cdn + '/upload', api + '/sendmessage']);
  assert.equal(metadata.media_type, 1);
  assert.equal(metadata.to_user_id, original.toUserId);
  assert.equal(metadata.rawsize, bytes.length);
  assert.equal(metadata.rawfilemd5, md5(bytes));
  assert.equal(metadata.filesize, uploadBytes.length);
  assert.equal(metadata.no_need_thumb, true);
  assert.equal(message.to_user_id, original.toUserId);
  assert.equal(message.context_token, original.contextToken);
  assert.equal(message.client_id, original.clientId);
  assert.deepEqual(message.item_list, [{ type: 2, image_item: {
    media: { encrypt_query_param: 'fixture-download',
      aes_key: Buffer.from(metadata.aeskey, 'ascii').toString('base64'), encrypt_type: 1 },
    mid_size: uploadBytes.length,
  } }]);
  const receive = createIlinkFileTransport({ request: async () => new Response(uploadBytes) });
  assert.deepEqual(await receive.download(message.item_list[0]), bytes);
});

test('rejects an unapproved, oversized, or unrecognized image before making requests', async () => {
  const { bytes } = directImageFixture();
  let requests = 0;
  const transport = createIlinkFileTransport({ request: async () => { requests++; } });
  for (const invalid of [{ stillAuthorized: undefined }, { stillAuthorized: async () => false },
    { contextToken: '' }, { signal: AbortSignal.abort() }, { bytes: pdf },
    { bytes: bytes.subarray(0, 8) }, { bytes: Buffer.alloc(MAX_NATIVE_FILE_BYTES + 1) }]) {
    const input = outbound({ bytes, stillAuthorized: async () => true, ...invalid });
    assert.deepEqual(await transport.sendImage(input), { outcome: 'rejected' });
  }
  assert.equal(requests, 0);
});

test('image authorization is rechecked after upload and an unknown submission is not retried', async () => {
  const { bytes } = directImageFixture();
  for (const revoked of [true, false]) {
    let authorized = true;
    const calls = [];
    const transport = createIlinkFileTransport({ request: async (url) => {
      calls.push(url.origin + url.pathname);
      if (url.pathname.endsWith('/getuploadurl')) return Response.json({ upload_param: 'fixture-upload' });
      if (url.pathname.endsWith('/upload')) {
        authorized = !revoked;
        return new Response(null, { headers: { 'x-encrypted-param': 'fixture-download' } });
      }
      throw new Error('simulated interruption after submission');
    } });
    const input = outbound({ bytes, stillAuthorized: async () => authorized });
    assert.deepEqual(await transport.sendImage(input), { outcome: revoked ? 'rejected' : 'unknown' });
    const expected = [api + '/getuploadurl', cdn + '/upload'];
    if (!revoked) expected.push(api + '/sendmessage');
    assert.deepEqual(calls, expected);
  }
});

test('context, size and filename are mandatory before a native file request', async () => {
  let requests = 0;
  const t = createIlinkFileTransport({ request: async () => { requests++; throw new Error('fixture error'); } });
  for (const overrides of [
    { contextToken: '' },
    { contextToken: 'token\n' },
    { name: '../fixture.pdf' },
    { bytes: Buffer.alloc(MAX_NATIVE_FILE_BYTES + 1) },
    { signal: AbortSignal.abort() },
  ]) assert.deepEqual(await t.sendFile(outbound(overrides)), { outcome: 'rejected' });
  assert.equal(requests, 0);
});
