import assert from 'node:assert/strict';
import { createCipheriv } from 'node:crypto';
import test from 'node:test';

import { createIlinkFileTransport, MAX_NATIVE_FILE_BYTES } from '../offline/ilink/file-transport.mjs';

const key = Buffer.alloc(16, 3);
const original = Buffer.from('89504e470d0a1a0a0000000d4948445200000001000000010802000000', 'hex');
const cipher = createCipheriv('aes-128-ecb', key, null);
const ciphertext = Buffer.concat([cipher.update(original), cipher.final()]);
const source = { encrypt_type: 1, encrypt_query_param: 'test-provider-image', aes_key: key.toString('base64') };
const image = (mid_size, media = source) => ({ type: 2, image_item: { media, mid_size } });

function receiver(body = ciphertext) {
  let requests = 0;
  const transport = createIlinkFileTransport({ eventArtifacts: true, request: async url => {
    assert.equal(url.origin, 'https://novac2c.cdn.weixin.qq.com');
    requests++;
    return new Response(body, { headers: { 'content-length': String(body.length) } });
  } });
  return { transport, requests: () => requests };
}

test('owner original photos treat the inbound middle-image length as a bounded hint', async () => {
  const { transport, requests } = receiver();
  const details = [];
  const owner = { ownerNativeImage: true, reportImageMetadata: notice => details.push(notice) };
  for (const hint of [0, original.length, 16]) assert.deepEqual(await transport.download(image(hint), owner), original);
  assert.deepEqual(details, ['image_size_hint_zero', 'image_size_hint_unaligned']);
  assert.equal(requests(), 3);
  await assert.rejects(transport.download(image(original.length), { allowMissingImageSize: true }),
    { message: 'attachment_metadata_invalid' });
  assert.equal(requests(), 3);
});

test('image diagnostics distinguish independent invalid fields before CDN access', async () => {
  const { transport, requests } = receiver();
  const details = [];
  const owner = { ownerNativeImage: true, reportImageMetadata: notice => details.push(notice) };
  await assert.rejects(transport.download(image('19', { ...source, encrypt_type: '1' }), owner),
    { message: 'attachment_metadata_invalid' });
  assert.deepEqual(details, ['image_encrypt_type_not_numeric', 'image_size_hint_not_integer']);
  details.length = 0;
  await assert.rejects(transport.download(image(MAX_NATIVE_FILE_BYTES + 32), owner), { message: 'attachment_too_large' });
  assert.deepEqual(details, ['image_size_hint_out_of_range']);
  assert.equal(requests(), 0);
});

test('owner photos still require encrypted original bytes and FILE still requires its declared length', async () => {
  const { transport, requests } = receiver();
  await assert.rejects(transport.download(image(0, { ...source, aes_key: undefined }), { ownerNativeImage: true }),
    { message: 'attachment_metadata_invalid' });
  assert.equal(requests(), 0);
  await assert.rejects(receiver(ciphertext.subarray(0, -1)).transport.download(image(0), { ownerNativeImage: true }),
    { message: 'attachment_integrity_failed' });
  const file = len => ({ type: 4, file_item: { media: source, file_name: 'fixture.zip', len: String(len) } });
  assert.deepEqual(await transport.download(file(original.length)), original);
  await assert.rejects(transport.download(file(original.length - 1), { ownerNativeImage: true }),
    { message: 'attachment_integrity_failed' });
});
